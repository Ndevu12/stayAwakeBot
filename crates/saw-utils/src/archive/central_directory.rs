//! Reads the central directory's entries in the order it lists them, refusing any entry outside the
//! stored-or-deflate, unencrypted, single-disk set.

use std::io::{BufReader, Read, Seek, SeekFrom};

use super::end_record::DirectoryPlacement;
use super::entry::{ArchiveEntry, Compression, decoded_name};
use super::error::ArchiveError;
use super::extra_fields::{RecordedPlacement, apply_extra_fields};
use super::fields::{read_field, read_structure, seek_to, u16_at, u32_at};

const ENTRY_SIGNATURE: u32 = 0x0201_4b50;
const ENTRY_HEADER_SIZE: usize = 46;
const NEWEST_EXTRACT_VERSION: u8 = 63;
pub(crate) const ENCRYPTED_FLAG: u16 = 1;
const PATCHED_DATA_FLAG: u16 = 1 << 5;
const STRONG_ENCRYPTION_FLAG: u16 = 1 << 6;
pub(crate) const UTF8_NAME_FLAG: u16 = 1 << 11;
const MASKED_DIRECTORY_FLAG: u16 = 1 << 13;

/// Read every entry the central directory lists. Takes the source and the directory's placement.
/// Returns the entries in directory order.
pub(crate) fn read_entries<R: Read + Seek>(source: &mut R, placement: &DirectoryPlacement) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    seek_to(source, SeekFrom::Start(placement.offset))?;
    let mut directory = BufReader::new(source.take(placement.size));
    let mut entries = Vec::new();
    let mut consumed: u64 = 0;
    while consumed < placement.size {
        let header: [u8; ENTRY_HEADER_SIZE] = read_structure(&mut directory, ArchiveError::CorruptDirectory)?;
        if u32_at(&header, 0) != ENTRY_SIGNATURE {
            return Err(ArchiveError::CorruptDirectory);
        }
        let name_length = u64::from(u16_at(&header, 28));
        let extra_length = u64::from(u16_at(&header, 30));
        let comment_length = u64::from(u16_at(&header, 32));
        let raw_name = read_field(&mut directory, name_length, ArchiveError::CorruptDirectory)?;
        let extra = read_field(&mut directory, extra_length, ArchiveError::CorruptDirectory)?;
        read_field(&mut directory, comment_length, ArchiveError::CorruptDirectory)?;
        entries.push(entry_from_header(&header, raw_name, &extra)?);
        consumed += ENTRY_HEADER_SIZE as u64 + name_length + extra_length + comment_length;
    }
    if entries.len() as u64 != placement.counted_entries {
        return Err(ArchiveError::CorruptDirectory);
    }
    Ok(entries)
}

/// Build one entry from its central directory header. Takes the fixed header, the raw name and the
/// extra fields. Returns the entry.
fn entry_from_header(header: &[u8; ENTRY_HEADER_SIZE], raw_name: Vec<u8>, extra: &[u8]) -> Result<ArchiveEntry, ArchiveError> {
    let flags = u16_at(header, 8);
    if header[6] > NEWEST_EXTRACT_VERSION {
        return Err(ArchiveError::UnsupportedVersion);
    }
    if flags & (ENCRYPTED_FLAG | STRONG_ENCRYPTION_FLAG | MASKED_DIRECTORY_FLAG) != 0 {
        return Err(ArchiveError::Encrypted);
    }
    if flags & PATCHED_DATA_FLAG != 0 {
        return Err(ArchiveError::PatchedData);
    }
    let compression = Compression::from_method(u16_at(header, 10))?;
    if u16_at(header, 34) != 0 {
        return Err(ArchiveError::SpansDisks);
    }
    let name = decoded_name(raw_name, flags & UTF8_NAME_FLAG != 0)?;
    let mut placement = RecordedPlacement {
        uncompressed_size: u64::from(u32_at(header, 24)),
        compressed_size: u64::from(u32_at(header, 20)),
        local_header_offset: u64::from(u32_at(header, 42)),
    };
    apply_extra_fields(extra, &mut placement)?;
    if compression == Compression::Stored && placement.compressed_size != placement.uncompressed_size {
        return Err(ArchiveError::SizeMismatch);
    }
    Ok(ArchiveEntry {
        name,
        compression,
        checksum: u32_at(header, 16),
        compressed_size: placement.compressed_size,
        uncompressed_size: placement.uncompressed_size,
        local_header_offset: placement.local_header_offset,
        data_limit: 0,
    })
}
