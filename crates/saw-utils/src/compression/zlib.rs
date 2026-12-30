//! Reads a zlib stream, the format git stores each object in: a header, a deflate stream, and the
//! Adler-32 checksum of what it holds.

use std::io::{self, Read};

use super::bits::{corrupt, BitReader};
use super::inflate::Inflater;

const DEFLATE_METHOD: u8 = 8;
const LARGEST_WINDOW_CODE: u8 = 7;
const PRESET_DICTIONARY_FLAG: u8 = 0x20;
const ADLER_MODULUS: u32 = 65521;

/// The bytes a zlib stream holds, checked against its checksum once the last of them is read.
pub struct ZlibReader<R> {
    inflater: Inflater<R>,
    header_read: bool,
    sums: (u32, u32),
    checked: bool,
    broken: bool,
}

impl<R: Read> ZlibReader<R> {
    /// Start reading the zlib stream a source holds.
    pub fn new(source: R) -> Self {
        ZlibReader { inflater: Inflater::over_bits(BitReader::new(source)), header_read: false, sums: (1, 0), checked: false, broken: false }
    }

    /// Read and check the stream's two header bytes.
    fn read_header(&mut self) -> io::Result<()> {
        let bits = self.inflater.bits();
        let method = bits.take(8)? as u8;
        let flags = bits.take(8)? as u8;
        let well_formed = method & 0x0f == DEFLATE_METHOD
            && method >> 4 <= LARGEST_WINDOW_CODE
            && (u16::from(method) << 8 | u16::from(flags)) % 31 == 0
            && flags & PRESET_DICTIONARY_FLAG == 0;
        if !well_formed {
            return Err(corrupt("a zlib header no compressor writes"));
        }
        self.header_read = true;
        Ok(())
    }

    /// Check the checksum written after the deflate stream against the bytes read.
    fn check_sum(&mut self) -> io::Result<()> {
        let bits = self.inflater.bits();
        bits.align_to_byte();
        let mut written = 0u32;
        for _ in 0..4 {
            written = written << 8 | bits.take(8)?;
        }
        self.checked = true;
        let (low, high) = self.sums;
        if written != high << 16 | low {
            return Err(corrupt("the bytes do not match the stream's checksum"));
        }
        Ok(())
    }

    /// Read the next bytes, the header before the first and the checksum after the last.
    fn read_checked(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.header_read {
            self.read_header()?;
        }
        let count = self.inflater.read(buffer)?;
        self.add_to_sum(&buffer[..count]);
        if self.inflater.finished() && !self.checked {
            self.check_sum()?;
        }
        Ok(count)
    }

    /// Add bytes to the running Adler-32 checksum.
    fn add_to_sum(&mut self, bytes: &[u8]) {
        let (mut low, mut high) = self.sums;
        for chunk in bytes.chunks(5552) {
            for byte in chunk {
                low += u32::from(*byte);
                high += low;
            }
            low %= ADLER_MODULUS;
            high %= ADLER_MODULUS;
        }
        self.sums = (low, high);
    }
}

impl<R: Read> Read for ZlibReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.broken {
            return Err(corrupt("a read after the stream failed"));
        }
        let read = self.read_checked(buffer);
        self.broken = read.is_err();
        read
    }
}
