//! Reads and writes a zlib stream, the format git stores each object in: a header, a deflate stream,
//! and the Adler-32 checksum of what it holds.

use std::io::{self, Read, Write};

use super::adler32::Adler32;
use super::bits::{corrupt, BitReader};
use super::deflate::Deflater;
use super::inflate::Inflater;

const DEFLATE_METHOD: u8 = 8;
const LARGEST_WINDOW_CODE: u8 = 7;
const PRESET_DICTIONARY_FLAG: u8 = 0x20;
/// The header a fast compressor writes: deflate, a full window, and the fastest level.
const FAST_HEADER: [u8; 2] = [0x78, 0x01];

/// The bytes a zlib stream holds, checked against its checksum once the last of them is read.
pub struct ZlibReader<R> {
    inflater: Inflater<R>,
    header_read: bool,
    sum: Adler32,
    checked: bool,
    broken: bool,
}

impl<R: Read> ZlibReader<R> {
    /// Start reading the zlib stream a source holds.
    pub fn new(source: R) -> Self {
        ZlibReader { inflater: Inflater::over_bits(BitReader::new(source)), header_read: false, sum: Adler32::new(), checked: false, broken: false }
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
        if written != self.sum.sum() {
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
        self.sum.update(&buffer[..count]);
        if self.inflater.finished() && !self.checked {
            self.check_sum()?;
        }
        Ok(count)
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

/// A zlib stream written to a sink as bytes are given, compressed the way a fast compressor does.
pub struct ZlibWriter<W: Write> {
    sink: W,
    deflater: Deflater,
    sum: Adler32,
    header_written: bool,
}

impl<W: Write> ZlibWriter<W> {
    /// Start a zlib stream into a sink.
    pub fn new(sink: W) -> Self {
        ZlibWriter { sink, deflater: Deflater::new(), sum: Adler32::new(), header_written: false }
    }

    /// Write the stream's header before its first bytes.
    fn write_header(&mut self) -> io::Result<()> {
        if !self.header_written {
            self.sink.write_all(&FAST_HEADER)?;
            self.header_written = true;
        }
        Ok(())
    }

    /// Write the last block and the checksum, and give back the sink.
    pub fn finish(mut self) -> io::Result<W> {
        self.write_header()?;
        let rest = self.deflater.finish();
        self.sink.write_all(&rest)?;
        self.sink.write_all(&self.sum.sum().to_be_bytes())?;
        Ok(self.sink)
    }
}

impl<W: Write> Write for ZlibWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_header()?;
        self.sum.update(bytes);
        let compressed = self.deflater.write(bytes);
        self.sink.write_all(&compressed)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}
