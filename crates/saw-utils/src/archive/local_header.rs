//! Checks an entry's local header against its central directory record, and finds where the
//! entry's bytes start.

use std::io::{Read, Seek, SeekFrom};

use super::central_directory::{ENCRYPTED_FLAG, UTF8_NAME_FLAG};
use super::entry::{ArchiveEntry, decoded_name};
use super::error::ArchiveError;
use super::fields::{read_field, read_structure, seek_to, u16_at, u32_at};

const LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;
const LOCAL_HEADER_SIZE: usize = 30;

/// Read an entry's local header and move the source to the entry's first byte of data. Takes the
/// source and the entry.
pub(crate) fn seek_to_entry_data<R: Read + Seek>(source: &mut R, entry: &ArchiveEntry) -> Result<(), ArchiveError> {
    seek_to(source, SeekFrom::Start(entry.local_header_offset))?;
    let header: [u8; LOCAL_HEADER_SIZE] = read_structure(source, ArchiveError::CorruptLocalHeader)?;
    if u32_at(&header, 0) != LOCAL_HEADER_SIGNATURE {
        return Err(ArchiveError::CorruptLocalHeader);
    }
    let flags = u16_at(&header, 6);
    if flags & ENCRYPTED_FLAG != 0 {
        return Err(ArchiveError::Encrypted);
    }
    if u16_at(&header, 8) != entry.compression.method() {
        return Err(ArchiveError::MethodMismatch);
    }
    let name_length = u64::from(u16_at(&header, 26));
    let extra_length = u64::from(u16_at(&header, 28));
    let raw_name = read_field(source, name_length, ArchiveError::CorruptLocalHeader)?;
    if decoded_name(raw_name, flags & UTF8_NAME_FLAG != 0)? != entry.name {
        return Err(ArchiveError::NameMismatch);
    }
    let data_start = entry.local_header_offset + LOCAL_HEADER_SIZE as u64 + name_length + extra_length;
    if data_start.checked_add(entry.compressed_size).is_none_or(|data_end| data_end > entry.data_limit) {
        return Err(ArchiveError::OverlappingEntries);
    }
    seek_to(source, SeekFrom::Start(data_start))?;
    Ok(())
}
