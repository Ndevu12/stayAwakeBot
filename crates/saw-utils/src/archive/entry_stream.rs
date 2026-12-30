//! Streams one entry's bytes, inflated where deflated, and refuses them when their size or CRC-32
//! differs from the central directory's record.

use std::io::{self, Read, Take};

use crate::compression::crc32::Crc32;
use crate::compression::inflate::Inflater;

use super::entry::{ArchiveEntry, Compression};
use super::error::ArchiveError;

/// The entry's held bytes, read as they are or through the inflater.
enum HeldBytes<'a, R> {
    Stored(Take<&'a mut R>),
    Deflated(Inflater<Take<&'a mut R>>),
}

/// Reads one entry's bytes. A read fails with an I/O error carrying an [`ArchiveError`] when the
/// bytes outrun or fall short of the recorded size, or the CRC-32 differs. The end is checked
/// before the last bytes are returned. Every read after a refusal repeats it.
pub struct EntryReader<'a, R> {
    held: HeldBytes<'a, R>,
    compressed_size: u64,
    expected_size: u64,
    expected_checksum: u32,
    produced: u64,
    checksum: Crc32,
    ended: bool,
    refusal: Option<ArchiveError>,
}

impl<'a, R: Read> EntryReader<'a, R> {
    /// Start reading an entry. Takes the source, already at the entry's first byte of data, and the
    /// entry. Returns the reader.
    pub(crate) fn new(source: &'a mut R, entry: &ArchiveEntry) -> Self {
        let raw = source.take(entry.compressed_size);
        let held = match entry.compression {
            Compression::Stored => HeldBytes::Stored(raw),
            Compression::Deflated => HeldBytes::Deflated(Inflater::new(raw)),
        };
        EntryReader {
            held,
            compressed_size: entry.compressed_size,
            expected_size: entry.uncompressed_size,
            expected_checksum: entry.checksum,
            produced: 0,
            checksum: Crc32::new(),
            ended: false,
            refusal: None,
        }
    }

    /// Read the next bytes from the held data. Takes the buffer. Returns how many bytes arrived.
    fn read_held(&mut self, buffer: &mut [u8]) -> Result<usize, ArchiveError> {
        match &mut self.held {
            HeldBytes::Stored(raw) => raw.read(buffer).map_err(|error| ArchiveError::SourceUnreadable(error.kind())),
            HeldBytes::Deflated(inflater) => inflater.read(buffer).map_err(|error| match error.kind() {
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => ArchiveError::CorruptDeflate,
                kind => ArchiveError::SourceUnreadable(kind),
            }),
        }
    }

    /// Give how many held bytes the reader has consumed. Returns the count.
    fn held_bytes_consumed(&self) -> u64 {
        match &self.held {
            HeldBytes::Stored(raw) => self.compressed_size - raw.limit(),
            HeldBytes::Deflated(inflater) => inflater.total_in(),
        }
    }

    /// Check the entry's end once every recorded byte has been produced: no byte beyond them, every
    /// held byte consumed, and the recorded CRC-32.
    fn check_end(&mut self) -> Result<(), ArchiveError> {
        let mut beyond = [0u8; 1];
        if self.read_held(&mut beyond)? != 0 || self.held_bytes_consumed() != self.compressed_size {
            return Err(ArchiveError::SizeMismatch);
        }
        if self.checksum.sum() != self.expected_checksum {
            return Err(ArchiveError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Read the next bytes and check them, and the entry's end with the last of them. Takes the
    /// buffer. Returns how many bytes it holds.
    fn read_checked(&mut self, buffer: &mut [u8]) -> Result<usize, ArchiveError> {
        if self.ended || buffer.is_empty() {
            return Ok(0);
        }
        let remaining = self.expected_size - self.produced;
        let arrived = if remaining == 0 {
            0
        } else {
            let wanted = buffer.len().min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let arrived = self.read_held(&mut buffer[..wanted])?;
            if arrived == 0 {
                return Err(ArchiveError::SizeMismatch);
            }
            self.checksum.update(&buffer[..arrived]);
            self.produced += arrived as u64;
            arrived
        };
        if self.produced == self.expected_size {
            self.check_end()?;
            self.ended = true;
        }
        Ok(arrived)
    }
}

impl<R: Read> Read for EntryReader<'_, R> {
    /// Read the entry's next bytes. Takes the buffer. Returns how many bytes it holds, zero at the
    /// checked end of the entry.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(refusal) = self.refusal {
            return Err(refusal.into_io());
        }
        self.read_checked(buffer).map_err(|refusal| {
            self.refusal = Some(refusal);
            refusal.into_io()
        })
    }
}
