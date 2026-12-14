//! Little-endian numbers read from a ZIP structure held in memory, and the exact reads and seeks
//! that fetch structures from the source.

use std::io::{Read, Seek, SeekFrom};

use super::error::ArchiveError;

/// Read the little-endian `u16` at a position. Takes the bytes and the position. Returns the number.
pub(crate) fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// Read the little-endian `u32` at a position. Takes the bytes and the position. Returns the number.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Read the little-endian `u64` at a position. Takes the bytes and the position. Returns the number.
pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut number = [0u8; 8];
    number.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(number)
}

/// Read a fixed-size structure from the source. Takes the source and the error a short read stands
/// for. Returns the structure's bytes.
pub(crate) fn read_structure<const SIZE: usize>(source: &mut impl Read, when_short: ArchiveError) -> Result<[u8; SIZE], ArchiveError> {
    let mut bytes = [0u8; SIZE];
    source.read_exact(&mut bytes).map_err(|error| ArchiveError::from_source(&error, when_short))?;
    Ok(bytes)
}

/// Read a variable-length field, growing the buffer by the bytes that arrive. Takes the source, the
/// field's recorded length and the error a short read stands for. Returns the field's bytes.
pub(crate) fn read_field(source: &mut impl Read, length: u64, when_short: ArchiveError) -> Result<Vec<u8>, ArchiveError> {
    let mut bytes = Vec::new();
    source.take(length).read_to_end(&mut bytes).map_err(|error| ArchiveError::from_source(&error, when_short))?;
    if bytes.len() as u64 != length {
        return Err(when_short);
    }
    Ok(bytes)
}

/// Move the source to a position. Takes the source and the position. Returns the new offset from
/// the start.
pub(crate) fn seek_to(source: &mut impl Seek, position: SeekFrom) -> Result<u64, ArchiveError> {
    source.seek(position).map_err(|error| ArchiveError::SourceUnreadable(error.kind()))
}
