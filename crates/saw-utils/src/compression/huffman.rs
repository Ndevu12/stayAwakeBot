//! The prefix codes a compressed block is written in: built from each symbol's code length, and
//! read one symbol at a time.

use std::io::{self, Read};

use super::bits::{corrupt, BitReader};
use super::format::MAX_CODE_BITS;

const FAST_BITS: u32 = 10;
const FAST_MASK: u64 = (1 << FAST_BITS) - 1;

/// One prefix code: a table for the short codes and the canonical order for the long ones.
pub struct PrefixCode {
    fast: Vec<u16>,
    counts: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
}

impl PrefixCode {
    /// Build the code each symbol's length gives, a length of zero for a symbol not used. Gives none
    /// for lengths that claim more codes than there are.
    pub fn from_lengths(lengths: &[u8]) -> Option<PrefixCode> {
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        for length in lengths {
            *counts.get_mut(usize::from(*length))? += 1;
        }
        counts[0] = 0;
        let mut unclaimed: i32 = 1;
        for count in &counts[1..] {
            unclaimed = (unclaimed << 1) - i32::from(*count);
            if unclaimed < 0 {
                return None;
            }
        }
        let mut next = [0u16; MAX_CODE_BITS + 2];
        for length in 1..=MAX_CODE_BITS {
            next[length + 1] = next[length] + counts[length];
        }
        let mut symbols = vec![0u16; usize::from(next[MAX_CODE_BITS + 1])];
        for (symbol, length) in lengths.iter().enumerate().filter(|(_, length)| **length > 0) {
            let slot = &mut next[usize::from(*length)];
            symbols[usize::from(*slot)] = symbol as u16;
            *slot += 1;
        }
        let mut fast = vec![0u16; 1 << FAST_BITS];
        let (mut code, mut index) = (0u32, 0usize);
        for length in 1..=MAX_CODE_BITS as u32 {
            for _ in 0..counts[length as usize] {
                if length <= FAST_BITS {
                    let entry = (symbols[index] << 4) | length as u16;
                    let mut slot = (code.reverse_bits() >> (32 - length)) as usize;
                    while slot < fast.len() {
                        fast[slot] = entry;
                        slot += 1 << length;
                    }
                }
                code += 1;
                index += 1;
            }
            code <<= 1;
        }
        Some(PrefixCode { fast, counts, symbols })
    }

    /// Read the next symbol from the bits.
    pub fn decode<R: Read>(&self, bits: &mut BitReader<R>) -> io::Result<u16> {
        let (held, count) = bits.peek(MAX_CODE_BITS as u32)?;
        let entry = self.fast[(held & FAST_MASK) as usize];
        let length = u32::from(entry & 15);
        if entry != 0 && length <= count {
            bits.drop_bits(length);
            return Ok(entry >> 4);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for count in &self.counts[1..] {
            code |= bits.take(1)? as i32;
            let count = i32::from(*count);
            if code - count < first {
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(corrupt("a code its table does not hold"))
    }
}
