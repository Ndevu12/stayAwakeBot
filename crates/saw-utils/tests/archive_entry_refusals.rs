//! Tests that the archive reader refuses, by name, an entry whose bytes cannot be trusted when it
//! is read: a corrupt or mismatched local header, data running into the next entry, a size or CRC-32
//! that differs from the record, and a corrupt deflate stream. No refused read hands out its last
//! bytes, and every read after a refusal repeats it.

mod support {
    pub mod zip_building;
}

use std::io::{Cursor, Read};

use saw_utils::archive::{Archive, ArchiveError};
use support::zip_building::{Built, Layout, Member, build, checksum, deflate};

/// Read one entry of an archive's bytes to its end. Returns the bytes or the refusal.
fn read_entry(bytes: Vec<u8>, index: usize) -> Result<Vec<u8>, ArchiveError> {
    let mut archive = Archive::open(Cursor::new(bytes))?;
    let mut reader = archive.open_entry(index)?;
    let mut data = Vec::new();
    match reader.read_to_end(&mut data) {
        Ok(_) => Ok(data),
        Err(error) => Err(ArchiveError::carried_by(&error).expect("the reader names its refusal")),
    }
}

/// Overwrite bytes at a position. Returns the changed bytes.
fn patched(mut bytes: Vec<u8>, at: usize, with: &[u8]) -> Vec<u8> {
    bytes[at..at + with.len()].copy_from_slice(with);
    bytes
}

/// An archive of a stored and a deflated member.
fn stored_and_deflated() -> Built {
    build(&[Member::stored("stored.json", b"{\"id\": \"MAL-1\"}"), Member::deflated("deflated.json", &b"[1, 2, 3]".repeat(40))],
          Layout::Plain, b"")
}

#[test]
fn a_corrupt_local_header_is_refused() {
    let built = stored_and_deflated();
    assert_eq!(read_entry(patched(built.bytes.clone(), built.local_headers[1], b"PK\x03\x09"), 1), Err(ArchiveError::CorruptLocalHeader));
    assert_eq!(read_entry(patched(built.bytes, built.local_headers[0] + 6, &[1, 0]), 0), Err(ArchiveError::Encrypted));
}

#[test]
fn a_local_header_with_another_compression_method_is_refused() {
    let built = stored_and_deflated();
    assert_eq!(read_entry(patched(built.bytes.clone(), built.local_headers[0] + 8, &[8, 0]), 0), Err(ArchiveError::MethodMismatch));
    assert_eq!(read_entry(patched(built.bytes, built.local_headers[1] + 8, &[0, 0]), 1), Err(ArchiveError::MethodMismatch));
}

#[test]
fn a_local_header_naming_another_file_is_refused() {
    let built = stored_and_deflated();
    assert_eq!(read_entry(patched(built.bytes.clone(), built.local_headers[0] + 30, b"S"), 0), Err(ArchiveError::NameMismatch));
    let non_ascii = patched(built.bytes, built.local_headers[0] + 30, b"\xe9");
    assert_eq!(read_entry(non_ascii, 0), Err(ArchiveError::UnrepresentableName));
}

#[test]
fn data_running_into_the_next_entry_is_refused() {
    let built = stored_and_deflated();
    let longer_extra = patched(built.bytes.clone(), built.local_headers[0] + 28, &[4, 0]);
    assert_eq!(read_entry(longer_extra, 0), Err(ArchiveError::OverlappingEntries));
    let larger_compressed = patched(built.bytes, built.central_entries[1] + 20, &[0xF0, 0x0F]);
    assert_eq!(read_entry(larger_compressed, 1), Err(ArchiveError::OverlappingEntries));
}

#[test]
fn a_size_that_differs_from_the_record_is_refused() {
    let built = stored_and_deflated();
    let size = built.central_entries[1] + 24;
    assert_eq!(read_entry(patched(built.bytes.clone(), size, &[200, 0, 0, 0]), 1), Err(ArchiveError::SizeMismatch));
    assert_eq!(read_entry(patched(built.bytes.clone(), size, &[0x6c, 1, 0, 0]), 1), Err(ArchiveError::SizeMismatch));
    let fewer_held = patched(built.bytes, built.central_entries[1] + 20, &[1]);
    let outcome = read_entry(fewer_held, 1);
    assert!(matches!(outcome, Err(ArchiveError::SizeMismatch | ArchiveError::CorruptDeflate)), "{outcome:?}");
}

#[test]
fn bytes_left_after_the_deflate_stream_ends_are_refused() {
    let data = b"held twice".to_vec();
    let mut built = build(&[Member::deflated("a", &data)], Layout::Plain, b"");
    let stream = deflate(&data);
    let grown = (stream.len() + 1) as u32;
    built.bytes.insert(built.local_headers[0] + 31 + stream.len(), 0);
    let central = built.central_entries[0] + 1;
    built.bytes = patched(built.bytes, central + 20, &grown.to_le_bytes());
    let directory = (built.directory_offset + 1) as u32;
    let end_record = built.bytes.len() - 22;
    built.bytes = patched(built.bytes, end_record + 16, &directory.to_le_bytes());
    assert_eq!(read_entry(built.bytes, 0), Err(ArchiveError::SizeMismatch));
}

#[test]
fn a_checksum_that_differs_is_refused_before_the_last_bytes_are_handed_out() {
    let built = stored_and_deflated();
    let wrong = (checksum(b"{\"id\": \"MAL-1\"}") ^ 1).to_le_bytes();
    let bytes = patched(built.bytes.clone(), built.central_entries[0] + 16, &wrong);
    assert_eq!(read_entry(bytes.clone(), 0), Err(ArchiveError::ChecksumMismatch));
    let mut archive = Archive::open(Cursor::new(bytes)).unwrap();
    let mut reader = archive.open_entry(0).unwrap();
    let mut buffer = [0u8; 64];
    let refusal = reader.read(&mut buffer).unwrap_err();
    assert_eq!(ArchiveError::carried_by(&refusal), Some(ArchiveError::ChecksumMismatch));
    let repeated = reader.read(&mut buffer).unwrap_err();
    assert_eq!(ArchiveError::carried_by(&repeated), Some(ArchiveError::ChecksumMismatch));
    let flipped_data = patched(built.bytes, built.local_headers[0] + 30 + "stored.json".len(), b"[");
    assert_eq!(read_entry(flipped_data, 0), Err(ArchiveError::ChecksumMismatch));
}

#[test]
fn a_corrupt_deflate_stream_is_refused() {
    let built = stored_and_deflated();
    let stream_start = built.local_headers[1] + 30 + "deflated.json".len();
    assert_eq!(read_entry(patched(built.bytes, stream_start, &[0xFF]), 1), Err(ArchiveError::CorruptDeflate));
}

#[test]
fn a_position_past_the_entries_is_refused() {
    assert_eq!(read_entry(stored_and_deflated().bytes, 2), Err(ArchiveError::NoSuchEntry));
}
