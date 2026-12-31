//! Writes one block of a deflate stream from its pieces, whichever way takes the fewest bits: coded
//! with codes built for it, coded with the fixed codes, or stored.

use std::sync::OnceLock;

use super::bit_writer::BitWriter;
use super::code_lengths::{canonical_codes, limited_lengths};
use super::format::{
    CODE_LENGTH_ORDER, DISTANCE_BASES, DISTANCE_EXTRA_BITS, END_OF_BLOCK, LENGTH_BASES, LENGTH_EXTRA_BITS, MAX_CODE_BITS, MAX_CODE_LENGTH_CODE_BITS, MOST_DISTANCE_CODES,
    MOST_LITERAL_CODES,
};

const FIRST_LENGTH_SYMBOL: usize = 257;
const FIXED_LITERAL_CODES: usize = 288;
const STORED: u32 = 0;
const FIXED: u32 = 1;
const CODED: u32 = 2;

/// One piece of a block: a literal byte, or a copy of earlier bytes with the symbols that write it.
#[derive(Clone, Copy)]
enum Piece {
    Literal(u8),
    Copy { length: u16, length_at: u8, distance: u16, distance_at: u8 },
}

/// A prefix code: each symbol's code length and its code, bits reversed for writing.
struct Code {
    lengths: Vec<u8>,
    codes: Vec<u16>,
}

impl Code {
    fn from_lengths(lengths: Vec<u8>) -> Self {
        let codes = canonical_codes(&lengths);
        Code { lengths, codes }
    }

    fn put(&self, bits: &mut BitWriter, symbol: usize) {
        bits.put(u32::from(self.codes[symbol]), u32::from(self.lengths[symbol]));
    }

    /// Write a symbol followed by the extra bits that come after it.
    fn put_with_extra(&self, bits: &mut BitWriter, symbol: usize, extra: u16, extra_bits: u8) {
        let length = u32::from(self.lengths[symbol]);
        bits.put(u32::from(self.codes[symbol]) | u32::from(extra) << length, length + u32::from(extra_bits));
    }
}

/// The pieces of one block and how often each symbol comes in them.
pub struct BlockPieces {
    pieces: Vec<Piece>,
    literal_counts: [u32; MOST_LITERAL_CODES],
    distance_counts: [u32; MOST_DISTANCE_CODES],
}

impl Default for BlockPieces {
    fn default() -> Self {
        BlockPieces { pieces: Vec::new(), literal_counts: [0; MOST_LITERAL_CODES], distance_counts: [0; MOST_DISTANCE_CODES] }
    }
}

impl BlockPieces {
    /// Make room for the pieces of a block of this many bytes.
    pub fn reserve(&mut self, bytes: usize) {
        self.pieces.reserve(bytes);
    }

    pub fn literal(&mut self, byte: u8) {
        self.literal_counts[usize::from(byte)] += 1;
        self.pieces.push(Piece::Literal(byte));
    }

    /// Add a copy of three to 258 bytes from one to 32,768 bytes back.
    pub fn copy(&mut self, length: usize, distance: usize) {
        let (length_at, distance_at) = (length_symbol(length), distance_symbol(distance));
        self.literal_counts[FIRST_LENGTH_SYMBOL + length_at] += 1;
        self.distance_counts[distance_at] += 1;
        self.pieces.push(Piece::Copy { length: length as u16, length_at: length_at as u8, distance: distance as u16, distance_at: distance_at as u8 });
    }

    /// Write the block that holds these bytes the way that takes the fewest bits, and empty it for the next.
    pub fn write(&mut self, bits: &mut BitWriter, bytes: &[u8], last: bool) {
        self.literal_counts[usize::from(END_OF_BLOCK)] += 1;
        let literals = Code::from_lengths(limited_lengths(&self.literal_counts, MAX_CODE_BITS));
        let distances = Code::from_lengths(limited_lengths(&self.distance_counts, MAX_CODE_BITS));
        let header = CodedHeader::new(&literals.lengths, &distances.lengths);
        let (fixed_literals, fixed_distances) = fixed_codes();
        let coded_bits = header.bits + self.symbol_bits(&literals, &distances);
        let fixed_bits = self.symbol_bits(fixed_literals, fixed_distances);
        let stored_bits = 7 + 32 + 8 * bytes.len() as u64;
        bits.put(u32::from(last), 1);
        if stored_bits <= coded_bits.min(fixed_bits) {
            bits.put(STORED, 2);
            bits.align_to_byte();
            bits.put(bytes.len() as u32, 16);
            bits.put(!(bytes.len() as u32) & 0xffff, 16);
            bits.put_bytes(bytes);
        } else if fixed_bits <= coded_bits {
            bits.put(FIXED, 2);
            self.write_pieces(bits, fixed_literals, fixed_distances);
        } else {
            bits.put(CODED, 2);
            header.write(bits);
            self.write_pieces(bits, &literals, &distances);
        }
        self.pieces.clear();
        self.literal_counts.fill(0);
        self.distance_counts.fill(0);
    }

    /// Count the bits the pieces and the block's end take in these codes, extra bits included.
    fn symbol_bits(&self, literals: &Code, distances: &Code) -> u64 {
        let coded = |counts: &[u32], lengths: &[u8]| counts.iter().zip(lengths).map(|(count, length)| u64::from(*count) * u64::from(*length)).sum::<u64>();
        let extra = |counts: &[u32], extra: &[u8]| counts.iter().zip(extra).map(|(count, bits)| u64::from(*count) * u64::from(*bits)).sum::<u64>();
        coded(&self.literal_counts, &literals.lengths)
            + coded(&self.distance_counts, &distances.lengths)
            + extra(&self.literal_counts[FIRST_LENGTH_SYMBOL..], &LENGTH_EXTRA_BITS)
            + extra(&self.distance_counts, &DISTANCE_EXTRA_BITS)
    }

    fn write_pieces(&self, bits: &mut BitWriter, literals: &Code, distances: &Code) {
        for piece in &self.pieces {
            match *piece {
                Piece::Literal(byte) => literals.put(bits, usize::from(byte)),
                Piece::Copy { length, length_at, distance, distance_at } => {
                    let (length_at, distance_at) = (usize::from(length_at), usize::from(distance_at));
                    literals.put_with_extra(bits, FIRST_LENGTH_SYMBOL + length_at, length - LENGTH_BASES[length_at], LENGTH_EXTRA_BITS[length_at]);
                    distances.put_with_extra(bits, distance_at, distance - DISTANCE_BASES[distance_at], DISTANCE_EXTRA_BITS[distance_at]);
                }
            }
        }
        literals.put(bits, usize::from(END_OF_BLOCK));
    }
}

/// The header of a block coded with codes built for it: how many codes it lists, and their lengths run-length coded.
struct CodedHeader {
    literals: usize,
    distances: usize,
    /// Each code-length symbol with the value of its extra bits.
    runs: Vec<(u8, u8)>,
    code: Code,
    listed: usize,
    bits: u64,
}

impl CodedHeader {
    fn new(literal_lengths: &[u8], distance_lengths: &[u8]) -> Self {
        let listed_up_to = |lengths: &[u8], least: usize| lengths.iter().rposition(|length| *length > 0).map_or(least, |last| (last + 1).max(least));
        let (literals, distances) = (listed_up_to(literal_lengths, FIRST_LENGTH_SYMBOL), listed_up_to(distance_lengths, 1));
        let mut runs = runs_of(&literal_lengths[..literals]);
        runs.extend(runs_of(&distance_lengths[..distances]));
        let mut counts = [0u32; CODE_LENGTH_ORDER.len()];
        runs.iter().for_each(|(symbol, _)| counts[usize::from(*symbol)] += 1);
        let code = Code::from_lengths(limited_lengths(&counts, MAX_CODE_LENGTH_CODE_BITS));
        let listed = CODE_LENGTH_ORDER.iter().rposition(|symbol| code.lengths[*symbol] > 0).map_or(4, |last| (last + 1).max(4));
        let run_bits: u64 = runs.iter().map(|(symbol, _)| u64::from(code.lengths[usize::from(*symbol)]) + u64::from(run_extra_bits(*symbol))).sum();
        let bits = 5 + 5 + 4 + 3 * listed as u64 + run_bits;
        CodedHeader { literals, distances, runs, code, listed, bits }
    }

    fn write(&self, bits: &mut BitWriter) {
        bits.put((self.literals - FIRST_LENGTH_SYMBOL) as u32, 5);
        bits.put((self.distances - 1) as u32, 5);
        bits.put((self.listed - 4) as u32, 4);
        CODE_LENGTH_ORDER[..self.listed].iter().for_each(|symbol| bits.put(u32::from(self.code.lengths[*symbol]), 3));
        for (symbol, extra) in &self.runs {
            self.code.put(bits, usize::from(*symbol));
            bits.put(u32::from(*extra), run_extra_bits(*symbol));
        }
    }
}

/// Give the place in the length table of a copy's length, from three to 258.
fn length_symbol(length: usize) -> usize {
    let past_shortest = length - 3;
    match past_shortest {
        255 => 28,
        0..=7 => past_shortest,
        _ => {
            let top = past_shortest.ilog2() as usize;
            4 * (top - 1) + (past_shortest >> (top - 2) & 3)
        }
    }
}

/// Give the place in the distance table of a copy's distance, from one to 32,768.
fn distance_symbol(distance: usize) -> usize {
    let past_nearest = distance - 1;
    if past_nearest < 4 {
        return past_nearest;
    }
    let top = past_nearest.ilog2() as usize;
    2 * top + (past_nearest >> (top - 1) & 1)
}

/// Code a list of code lengths: zeros by runs, a length repeated by repeat codes.
fn runs_of(lengths: &[u8]) -> Vec<(u8, u8)> {
    let (mut runs, mut at, mut previous) = (Vec::new(), 0, None);
    while at < lengths.len() {
        let length = lengths[at];
        let same = lengths[at..].iter().take_while(|other| **other == length).count();
        if length == 0 && same >= 3 {
            let taken = same.min(138);
            runs.push(if taken >= 11 { (18, (taken - 11) as u8) } else { (17, (taken - 3) as u8) });
            (at, previous) = (at + taken, None);
        } else if previous == Some(length) && same >= 3 {
            let taken = same.min(6);
            runs.push((16, (taken - 3) as u8));
            at += taken;
        } else {
            runs.push((length, 0));
            (at, previous) = (at + 1, Some(length));
        }
    }
    runs
}

fn run_extra_bits(symbol: u8) -> u32 {
    match symbol {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

/// Give the fixed codes: for literals and lengths, and for distances.
fn fixed_codes() -> (&'static Code, &'static Code) {
    static FIXED_CODES: OnceLock<(Code, Code)> = OnceLock::new();
    let (literals, distances) = FIXED_CODES.get_or_init(|| {
        let lengths = (0..FIXED_LITERAL_CODES).map(|symbol| match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        });
        (Code::from_lengths(lengths.collect()), Code::from_lengths(vec![5; MOST_DISTANCE_CODES]))
    });
    (literals, distances)
}
