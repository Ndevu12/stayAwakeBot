//! Reads a raw deflate stream, the format zip entries and zlib streams carry, block by block.

use std::io::{self, Read};
use std::sync::OnceLock;

use super::bits::{corrupt, BitReader};
use super::huffman::PrefixCode;

const WINDOW_BYTES: usize = 32 * 1024;
const TRIM_AT_BYTES: usize = 2 * WINDOW_BYTES;
const END_OF_BLOCK: u16 = 256;
const LENGTH_BASES: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA_BITS: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASES: [u16; 30] =
    [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DISTANCE_EXTRA_BITS: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CODE_LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
const MOST_LITERAL_CODES: usize = 286;
const MOST_DISTANCE_CODES: usize = 30;

/// Where in the stream the next bytes come from.
enum Block {
    Header,
    Stored(u32),
    Coded(Box<(PrefixCode, PrefixCode)>),
    Fixed,
}

/// The bytes a raw deflate stream holds, read from its source as they are asked for.
pub struct Inflater<R> {
    bits: BitReader<R>,
    output: Vec<u8>,
    delivered: usize,
    written: u64,
    block: Block,
    last_block: bool,
    finished: bool,
    broken: bool,
}

impl<R: Read> Inflater<R> {
    /// Start reading the deflate stream a source holds.
    pub fn new(source: R) -> Self {
        Self::over_bits(BitReader::new(source))
    }

    /// Start reading a deflate stream from bits already partly read.
    pub(crate) fn over_bits(bits: BitReader<R>) -> Self {
        Inflater { bits, output: Vec::new(), delivered: 0, written: 0, block: Block::Header, last_block: false, finished: false, broken: false }
    }

    /// Count the bytes of the source the stream used up to now, all of it once its last block ended.
    pub fn total_in(&self) -> u64 {
        self.bits.bytes_consumed()
    }

    /// Whether the stream's last block has ended.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// The bits after the stream, for what a format writes behind it.
    pub(crate) fn bits(&mut self) -> &mut BitReader<R> {
        &mut self.bits
    }

    /// Decode until at least a count of bytes waits to be delivered or the stream ends.
    fn decode_until(&mut self, wanted: usize) -> io::Result<()> {
        while self.output.len() - self.delivered < wanted && !self.finished {
            match std::mem::replace(&mut self.block, Block::Header) {
                Block::Header => self.start_block()?,
                Block::Stored(0) => self.end_block(),
                Block::Stored(left) => {
                    let byte = self.bits.take(8)? as u8;
                    self.push(byte);
                    self.block = Block::Stored(left - 1);
                }
                Block::Fixed => {
                    let (literals, distances) = fixed_codes();
                    if !self.decode_run(literals, distances, wanted)? {
                        self.block = Block::Fixed;
                    }
                }
                Block::Coded(pair) => {
                    if !self.decode_run(&pair.0, &pair.1, wanted)? {
                        self.block = Block::Coded(pair);
                    }
                }
            }
        }
        Ok(())
    }

    /// Read a block's header and get ready for its bytes.
    fn start_block(&mut self) -> io::Result<()> {
        self.last_block = self.bits.take(1)? == 1;
        self.block = match self.bits.take(2)? {
            0 => {
                self.bits.align_to_byte();
                let length = self.bits.take(16)?;
                if length != !self.bits.take(16)? & 0xffff {
                    return Err(corrupt("a stored block's length does not match its check"));
                }
                Block::Stored(length)
            }
            1 => Block::Fixed,
            2 => Block::Coded(Box::new(self.read_codes()?)),
            _ => return Err(corrupt("a block of a kind there is none of")),
        };
        Ok(())
    }

    /// Read the codes a block names in its header.
    fn read_codes(&mut self) -> io::Result<(PrefixCode, PrefixCode)> {
        let literal_count = self.bits.take(5)? as usize + 257;
        let distance_count = self.bits.take(5)? as usize + 1;
        let length_code_count = self.bits.take(4)? as usize + 4;
        if literal_count > MOST_LITERAL_CODES || distance_count > MOST_DISTANCE_CODES {
            return Err(corrupt("more codes than a block has"));
        }
        let mut length_lengths = [0u8; 19];
        for slot in &CODE_LENGTH_ORDER[..length_code_count] {
            length_lengths[*slot] = self.bits.take(3)? as u8;
        }
        let length_code = PrefixCode::from_lengths(&length_lengths).ok_or_else(|| corrupt("lengths its code cannot have"))?;
        let mut lengths = vec![0u8; literal_count + distance_count];
        let mut at = 0;
        while at < lengths.len() {
            let symbol = length_code.decode(&mut self.bits)?;
            let (repeated, times) = match symbol {
                0..=15 => (symbol as u8, 1),
                16 if at > 0 => (lengths[at - 1], 3 + self.bits.take(2)? as usize),
                17 => (0, 3 + self.bits.take(3)? as usize),
                18 => (0, 11 + self.bits.take(7)? as usize),
                _ => return Err(corrupt("a repeat with nothing before it")),
            };
            let slots = lengths.get_mut(at..at + times).ok_or_else(|| corrupt("lengths past the codes named"))?;
            slots.fill(repeated);
            at += times;
        }
        if lengths[usize::from(END_OF_BLOCK)] == 0 {
            return Err(corrupt("a block with no end"));
        }
        let literals = PrefixCode::from_lengths(&lengths[..literal_count]).ok_or_else(|| corrupt("lengths its literal code cannot have"))?;
        let distances = PrefixCode::from_lengths(&lengths[literal_count..]).ok_or_else(|| corrupt("lengths its distance code cannot have"))?;
        Ok((literals, distances))
    }

    /// Decode a block's symbols until a count of bytes waits or the block ends. Gives whether it ended.
    fn decode_run(&mut self, literals: &PrefixCode, distances: &PrefixCode, wanted: usize) -> io::Result<bool> {
        self.output.reserve(wanted);
        while self.output.len() - self.delivered < wanted {
            if self.decode_symbol(literals, distances)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Decode one literal, or one copy of earlier bytes. Gives whether it was the block's end.
    fn decode_symbol(&mut self, literals: &PrefixCode, distances: &PrefixCode) -> io::Result<bool> {
        let symbol = literals.decode(&mut self.bits)?;
        if symbol < END_OF_BLOCK {
            self.push(symbol as u8);
            return Ok(false);
        }
        if symbol == END_OF_BLOCK {
            self.end_block();
            return Ok(true);
        }
        let index = usize::from(symbol - 257);
        let (Some(base), Some(extra)) = (LENGTH_BASES.get(index), LENGTH_EXTRA_BITS.get(index)) else {
            return Err(corrupt("a length code there is none of"));
        };
        let length = usize::from(*base) + self.bits.take(u32::from(*extra))? as usize;
        let index = usize::from(distances.decode(&mut self.bits)?);
        let (Some(base), Some(extra)) = (DISTANCE_BASES.get(index), DISTANCE_EXTRA_BITS.get(index)) else {
            return Err(corrupt("a distance code there is none of"));
        };
        let distance = usize::from(*base) + self.bits.take(u32::from(*extra))? as usize;
        if distance as u64 > self.written || distance > self.output.len() {
            return Err(corrupt("a copy from before the stream's start"));
        }
        let start = self.output.len() - distance;
        if distance >= length {
            self.output.extend_from_within(start..start + length);
        } else {
            for at in start..start + length {
                self.output.push(self.output[at]);
            }
        }
        self.written += length as u64;
        Ok(false)
    }

    /// End the block, and the stream with its last block.
    fn end_block(&mut self) {
        self.block = Block::Header;
        self.finished = self.last_block;
    }

    /// Add one decoded byte.
    fn push(&mut self, byte: u8) {
        self.output.push(byte);
        self.written += 1;
    }
}

impl<R: Read> Read for Inflater<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.broken {
            return Err(corrupt("a read after the stream failed"));
        }
        if buffer.is_empty() {
            return Ok(0);
        }
        if let Err(error) = self.decode_until(buffer.len()) {
            self.broken = true;
            return Err(error);
        }
        let count = (self.output.len() - self.delivered).min(buffer.len());
        buffer[..count].copy_from_slice(&self.output[self.delivered..self.delivered + count]);
        self.delivered += count;
        if self.delivered >= TRIM_AT_BYTES {
            let cut = self.delivered.min(self.output.len() - WINDOW_BYTES);
            self.output.drain(..cut);
            self.delivered -= cut;
        }
        Ok(count)
    }
}

/// The two codes every fixed block uses.
fn fixed_codes() -> (&'static PrefixCode, &'static PrefixCode) {
    static CODES: OnceLock<(PrefixCode, PrefixCode)> = OnceLock::new();
    let (literals, distances) = CODES.get_or_init(|| {
        let mut lengths = [8u8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        let literals = PrefixCode::from_lengths(&lengths).expect("the fixed literal code");
        let distances = PrefixCode::from_lengths(&[5u8; 30]).expect("the fixed distance code");
        (literals, distances)
    });
    (literals, distances)
}
