//! Compresses bytes into a raw deflate stream, block by block, finding copies the way a fast
//! compressor does.

use super::bit_writer::BitWriter;
use super::block_writing::BlockPieces;
use super::format::WINDOW_BYTES;

/// The most bytes one block holds: the most a stored block can.
const BLOCK_BYTES: usize = 65_535;
const MOST_HASH_BITS: u32 = 15;
const LEAST_HASH_BITS: u32 = 8;
/// How many earlier places holding the same three bytes are tried.
const MOST_TRIES: usize = 4;
/// A copy this long ends the search for a longer one.
const GOOD_ENOUGH: usize = 8;
/// The longest copy whose every place is noted for later copies, a longer one noting only its first.
const MOST_NOTED_COPY: usize = 4;
const SHORTEST_COPY: usize = 3;
const LONGEST_COPY: usize = 258;

/// A raw deflate stream being written, each block compressed once the bytes fill it.
#[derive(Default)]
pub struct Deflater {
    window: Vec<u8>,
    /// The stream position of the window's first byte.
    start: u64,
    /// Where in the window the bytes no block holds yet begin.
    pending: usize,
    /// The last place each hash of three bytes was seen, as its stream position plus one in 32 bits, zero for none.
    heads: Vec<u32>,
    /// The place seen before each place with the same hash, written the same way.
    earlier: Vec<u32>,
    hash_shift: u32,
    /// How far back the last copy reached, tried first for the next.
    last_distance: usize,
    block: BlockPieces,
    bits: BitWriter,
}

impl Deflater {
    /// Start a stream of no bytes.
    pub fn new() -> Self {
        Deflater::default()
    }

    /// Add bytes, giving the compressed bytes of each block they fill.
    pub fn write(&mut self, bytes: &[u8]) -> Vec<u8> {
        for piece in bytes.chunks(BLOCK_BYTES) {
            self.window.extend_from_slice(piece);
            while self.window.len() - self.pending > BLOCK_BYTES {
                self.compress_block(BLOCK_BYTES, false);
            }
        }
        self.bits.take_bytes()
    }

    /// Write the last block, giving the rest of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        self.compress_block(self.window.len() - self.pending, true);
        self.bits.align_to_byte();
        self.bits.take_bytes()
    }

    /// Size the tables that find copies by the first block: a stream that is one short block needs small ones.
    fn prepare_tables(&mut self, size: usize, last: bool) {
        if !self.heads.is_empty() {
            return;
        }
        let reach = if last { size.max(1).next_power_of_two().min(WINDOW_BYTES) } else { WINDOW_BYTES };
        let hash_bits = (reach.trailing_zeros() + 1).clamp(LEAST_HASH_BITS, MOST_HASH_BITS);
        self.hash_shift = 32 - hash_bits;
        self.heads = vec![0; 1 << hash_bits];
        self.earlier = vec![0; reach];
    }

    fn compress_block(&mut self, size: usize, last: bool) {
        self.prepare_tables(size, last);
        self.block.reserve(size);
        let (begin, end) = (self.pending, self.pending + size);
        let mut at = begin;
        while at < end {
            if at + SHORTEST_COPY > self.window.len() {
                self.block.literal(self.window[at]);
                at += 1;
                continue;
            }
            let hash = self.hash_at(at);
            let (length, distance) = self.longest_copy(at, end, hash);
            self.note(at, hash);
            if length >= SHORTEST_COPY {
                self.block.copy(length, distance);
                self.last_distance = distance;
                if length <= MOST_NOTED_COPY {
                    (at + 1..at + length).for_each(|place| self.remember(place));
                }
                at += length;
            } else {
                self.block.literal(self.window[at]);
                at += 1;
            }
        }
        self.block.write(&mut self.bits, &self.window[begin..end], last);
        self.pending = end;
        if self.pending > 2 * WINDOW_BYTES {
            let dropped = self.pending - WINDOW_BYTES;
            self.window.drain(..dropped);
            self.start += dropped as u64;
            self.pending -= dropped;
        }
    }

    fn position_of(&self, place: usize) -> u32 {
        (self.start + place as u64) as u32
    }

    fn hash_at(&self, place: usize) -> usize {
        let bytes = &self.window[place..place + 3];
        let value = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
        (value.wrapping_mul(0x9e37_79b1) >> self.hash_shift) as usize
    }

    /// Note a place under the hash of the three bytes starting there.
    fn remember(&mut self, place: usize) {
        if place + SHORTEST_COPY <= self.window.len() {
            self.note(place, self.hash_at(place));
        }
    }

    fn note(&mut self, place: usize, hash: usize) {
        let position = self.position_of(place);
        let slot = position as usize & (self.earlier.len() - 1);
        self.earlier[slot] = self.heads[hash];
        self.heads[hash] = position.wrapping_add(1);
    }

    /// Find the longest copy of earlier bytes that the bytes at a place repeat, ending by the block's end.
    fn longest_copy(&self, at: usize, end: usize, hash: usize) -> (usize, usize) {
        let most = (end - at).min(LONGEST_COPY);
        if most < SHORTEST_COPY {
            return (0, 0);
        }
        let (here, reach) = (self.position_of(at), at.min(WINDOW_BYTES));
        let (mut best, mut best_distance, mut tried_distance) = (SHORTEST_COPY - 1, 0, 0);
        if (1..=reach).contains(&self.last_distance) && self.window[at - self.last_distance] == self.window[at] {
            let from = at - self.last_distance;
            let length = same_prefix(&self.window[from..from + most], &self.window[at..at + most]);
            if length >= GOOD_ENOUGH.min(most) {
                return (length, self.last_distance);
            }
            if length > best {
                (best, best_distance) = (length, self.last_distance);
            }
        }
        let mut noted = self.heads[hash];
        for _ in 0..MOST_TRIES {
            let distance = here.wrapping_sub(noted.wrapping_sub(1)) as usize;
            if noted == 0 || distance <= tried_distance || distance > reach {
                break;
            }
            tried_distance = distance;
            let from = at - distance;
            if self.window[from + best] == self.window[at + best] && self.window[from] == self.window[at] {
                let length = same_prefix(&self.window[from..from + most], &self.window[at..at + most]);
                if length > best {
                    (best, best_distance) = (length, distance);
                    if length >= GOOD_ENOUGH.min(most) {
                        break;
                    }
                }
            }
            noted = self.earlier[noted.wrapping_sub(1) as usize & (self.earlier.len() - 1)];
        }
        if best_distance == 0 { (0, 0) } else { (best, best_distance) }
    }
}

/// Count how many bytes two runs of bytes begin with in common.
fn same_prefix(one: &[u8], other: &[u8]) -> usize {
    let mut at = 0;
    while at + 8 <= one.len() {
        let word = |bytes: &[u8]| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default());
        let difference = word(one) ^ word(other);
        if difference != 0 {
            return at + (difference.trailing_zeros() / 8) as usize;
        }
        at += 8;
    }
    at + one[at..].iter().zip(&other[at..]).take_while(|(this, that)| this == that).count()
}
