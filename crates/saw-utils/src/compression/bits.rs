//! Reads a compressed stream's bits, least significant first, from any source of bytes.

use std::io::{self, Read};

const SOURCE_BUFFER_BYTES: usize = 32 * 1024;
const MOST_HELD_BITS: u32 = 56;

/// The bits of a stream, read ahead from its source and handed out a few at a time.
pub struct BitReader<R> {
    source: R,
    buffer: Box<[u8]>,
    at: usize,
    end: usize,
    source_ended: bool,
    bits: u64,
    count: u32,
    pulled: u64,
}

impl<R: Read> BitReader<R> {
    /// Start reading the bits of a source.
    pub fn new(source: R) -> Self {
        BitReader { source, buffer: vec![0; SOURCE_BUFFER_BYTES].into_boxed_slice(), at: 0, end: 0, source_ended: false, bits: 0, count: 0, pulled: 0 }
    }

    /// Take the next bits, up to a word of them, with the bit read first the lowest.
    pub fn take(&mut self, wanted: u32) -> io::Result<u32> {
        if self.count < wanted {
            self.fill()?;
            if self.count < wanted {
                return Err(truncated());
            }
        }
        let value = (self.bits & ((1u64 << wanted) - 1)) as u32;
        self.drop_bits(wanted);
        Ok(value)
    }

    /// Look at the bits held without taking them, reading more first when few are held.
    pub fn peek(&mut self, wanted: u32) -> io::Result<(u64, u32)> {
        if self.count < wanted {
            self.fill()?;
        }
        Ok((self.bits, self.count))
    }

    /// Take bits already seen with `peek`.
    pub fn drop_bits(&mut self, taken: u32) {
        self.bits = self.bits.checked_shr(taken).unwrap_or(0);
        self.count -= taken;
    }

    /// Skip to the start of the next whole byte.
    pub fn align_to_byte(&mut self) {
        self.drop_bits(self.count % 8);
    }

    /// Count the bytes of the source used by the bits handed out until now, a byte partly used counted whole.
    pub fn bytes_consumed(&self) -> u64 {
        self.pulled - u64::from(self.count / 8)
    }

    /// Read more bytes into the bits held, up to the most it holds or the end of the source.
    fn fill(&mut self) -> io::Result<()> {
        if self.end - self.at >= 8 && self.count <= MOST_HELD_BITS {
            let mut next = [0u8; 8];
            next.copy_from_slice(&self.buffer[self.at..self.at + 8]);
            let added = (63 - self.count) / 8;
            let held = self.count + 8 * added;
            let mut value = u64::from_le_bytes(next) << self.count;
            if held < 64 {
                value &= (1u64 << held) - 1;
            }
            self.bits |= value;
            self.count = held;
            self.at += added as usize;
            self.pulled += u64::from(added);
            return Ok(());
        }
        while self.count <= MOST_HELD_BITS {
            let Some(byte) = self.next_byte()? else { break };
            self.bits |= u64::from(byte) << self.count;
            self.count += 8;
            self.pulled += 1;
        }
        Ok(())
    }

    /// Give the source's next byte, none at its end.
    fn next_byte(&mut self) -> io::Result<Option<u8>> {
        while self.at == self.end {
            if self.source_ended {
                return Ok(None);
            }
            match self.source.read(&mut self.buffer) {
                Ok(0) => self.source_ended = true,
                Ok(read) => (self.at, self.end) = (0, read),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        self.at += 1;
        Ok(Some(self.buffer[self.at - 1]))
    }
}

/// The error for a stream that ends before its last block does.
pub fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "the compressed stream ends early")
}

/// The error for a stream whose bytes no compressor writes.
pub fn corrupt(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("corrupt compressed stream: {what}"))
}
