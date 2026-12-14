//! Finds the central directory from the end-of-central-directory record and, where the archive has
//! them, the ZIP64 end records.

use std::io::{Read, Seek, SeekFrom};

use super::error::ArchiveError;
use super::fields::{read_field, read_structure, seek_to, u16_at, u32_at, u64_at};

const END_RECORD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const END_RECORD_SIZE: usize = 22;
const LONGEST_COMMENT: usize = 0xFFFF;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const ZIP64_LOCATOR_SIZE: u64 = 20;
const ZIP64_END_RECORD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_END_RECORD_SIZE: u64 = 56;

/// Where the central directory lies, and how many entries the end records count in it.
pub(crate) struct DirectoryPlacement {
    pub(crate) offset: u64,
    pub(crate) size: u64,
    pub(crate) counted_entries: u64,
}

/// Read the end records. Takes the source. Returns the central directory's placement.
pub(crate) fn locate_directory<R: Read + Seek>(source: &mut R) -> Result<DirectoryPlacement, ArchiveError> {
    let (end_record_offset, end_record) = find_end_record(source)?;
    if let Some(placement) = read_zip64_placement(source, end_record_offset)? {
        return Ok(placement);
    }
    let (disk, directory_disk) = (u16_at(&end_record, 4), u16_at(&end_record, 6));
    let (entries_on_disk, counted_entries) = (u16_at(&end_record, 8), u16_at(&end_record, 10));
    if disk != 0 || directory_disk != 0 || entries_on_disk != counted_entries {
        return Err(ArchiveError::SpansDisks);
    }
    let placement = DirectoryPlacement {
        offset: u64::from(u32_at(&end_record, 16)),
        size: u64::from(u32_at(&end_record, 12)),
        counted_entries: u64::from(counted_entries),
    };
    if placement.offset + placement.size != end_record_offset {
        return Err(ArchiveError::DirectoryMisplaced);
    }
    Ok(placement)
}

/// Find the end-of-central-directory record: at the very end of a source with no comment, else the
/// last signature within the longest comment's reach. Takes the source. Returns the record's
/// offset and bytes.
fn find_end_record<R: Read + Seek>(source: &mut R) -> Result<(u64, [u8; END_RECORD_SIZE]), ArchiveError> {
    let source_length = seek_to(source, SeekFrom::End(0))?;
    if source_length < END_RECORD_SIZE as u64 {
        return Err(ArchiveError::NotAnArchive);
    }
    let tail_length = source_length.min((LONGEST_COMMENT + END_RECORD_SIZE) as u64);
    let tail_start = seek_to(source, SeekFrom::Start(source_length - tail_length))?;
    let tail = read_field(source, tail_length, ArchiveError::NotAnArchive)?;
    let last_record = tail.len() - END_RECORD_SIZE;
    let record_at = if tail[last_record..].starts_with(END_RECORD_SIGNATURE) && tail.ends_with(&[0, 0]) {
        last_record
    } else {
        tail.windows(4).rposition(|window| window == END_RECORD_SIGNATURE).ok_or(ArchiveError::NotAnArchive)?
    };
    let record: [u8; END_RECORD_SIZE] = tail
        .get(record_at..record_at + END_RECORD_SIZE)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ArchiveError::NotAnArchive)?;
    let comment_length = usize::from(u16_at(&record, 20));
    if record_at + END_RECORD_SIZE + comment_length != tail.len() {
        return Err(ArchiveError::TrailingData);
    }
    Ok((tail_start + record_at as u64, record))
}

/// Read the ZIP64 locator before the end record and the ZIP64 end record it points to. Takes the
/// source and the end record's offset. Returns the directory's placement from the ZIP64 record, or
/// `None` for an archive with no ZIP64 locator.
fn read_zip64_placement<R: Read + Seek>(source: &mut R, end_record_offset: u64) -> Result<Option<DirectoryPlacement>, ArchiveError> {
    let Some(locator_offset) = end_record_offset.checked_sub(ZIP64_LOCATOR_SIZE) else { return Ok(None) };
    seek_to(source, SeekFrom::Start(locator_offset))?;
    let locator: [u8; ZIP64_LOCATOR_SIZE as usize] = read_structure(source, ArchiveError::CorruptZip64EndRecord)?;
    if u32_at(&locator, 0) != ZIP64_LOCATOR_SIGNATURE {
        return Ok(None);
    }
    let (record_disk, record_offset, disk_count) = (u32_at(&locator, 4), u64_at(&locator, 8), u32_at(&locator, 16));
    if record_disk != 0 || disk_count > 1 {
        return Err(ArchiveError::SpansDisks);
    }
    let room_for_record = locator_offset.checked_sub(record_offset).filter(|room| *room >= ZIP64_END_RECORD_SIZE);
    let Some(room_for_record) = room_for_record else { return Err(ArchiveError::CorruptZip64EndRecord) };
    seek_to(source, SeekFrom::Start(record_offset))?;
    let record: [u8; ZIP64_END_RECORD_SIZE as usize] = read_structure(source, ArchiveError::CorruptZip64EndRecord)?;
    let recorded_size = u64_at(&record, 4);
    if u32_at(&record, 0) != ZIP64_END_RECORD_SIGNATURE || recorded_size.checked_add(12) != Some(room_for_record) {
        return Err(ArchiveError::CorruptZip64EndRecord);
    }
    let (disk, directory_disk) = (u32_at(&record, 16), u32_at(&record, 20));
    let (entries_on_disk, counted_entries) = (u64_at(&record, 24), u64_at(&record, 32));
    if disk != 0 || directory_disk != 0 || entries_on_disk != counted_entries {
        return Err(ArchiveError::SpansDisks);
    }
    let placement = DirectoryPlacement { offset: u64_at(&record, 48), size: u64_at(&record, 40), counted_entries };
    if placement.offset.checked_add(placement.size) != Some(record_offset) {
        return Err(ArchiveError::DirectoryMisplaced);
    }
    Ok(Some(placement))
}
