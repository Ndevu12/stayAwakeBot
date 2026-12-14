//! Tests that the archive reader refuses, by name, every archive outside its narrow set when it
//! opens one: no end record, trailing or prepended data, more than one disk, corrupt ZIP64 end
//! records or directory, encryption, patch data, other methods, newer versions, names it cannot
//! represent, duplicate names and overlapping entries.

mod support {
    pub mod zip_building;
}

use std::io::Cursor;

use saw_utils::archive::{Archive, ArchiveError};
use support::zip_building::{Built, Layout, Member, build};

/// A plain archive of two deflated members.
fn two_members(layout: Layout) -> Built {
    build(&[Member::deflated("one.json", b"{\"id\": 1}"), Member::deflated("two.json", b"{\"id\": 2}")], layout, b"")
}

/// Open bytes expecting a refusal. Returns the refusal.
fn refusal(bytes: Vec<u8>) -> ArchiveError {
    Archive::open(Cursor::new(bytes)).err().expect("the archive should be refused")
}

/// Overwrite bytes at a position. Returns the changed bytes.
fn patched(mut bytes: Vec<u8>, at: usize, with: &[u8]) -> Vec<u8> {
    bytes[at..at + with.len()].copy_from_slice(with);
    bytes
}

#[test]
fn bytes_with_no_end_record_are_not_an_archive() {
    assert_eq!(refusal(Vec::new()), ArchiveError::NotAnArchive);
    assert_eq!(refusal(b"not a zip file at all, just text".to_vec()), ArchiveError::NotAnArchive);
    let built = two_members(Layout::Plain);
    assert_eq!(refusal(built.bytes[..built.bytes.len() - 1].to_vec()), ArchiveError::NotAnArchive);
}

#[test]
fn bytes_after_the_comment_are_refused() {
    let mut bytes = build(&[Member::stored("a", b"x")], Layout::Plain, b"note").bytes;
    bytes.extend_from_slice(b"tail");
    assert_eq!(refusal(bytes), ArchiveError::TrailingData);
}

#[test]
fn prepended_bytes_misplace_the_directory() {
    let mut bytes = b"#!/bin/sh\n".to_vec();
    bytes.extend(two_members(Layout::Plain).bytes);
    assert_eq!(refusal(bytes), ArchiveError::DirectoryMisplaced);
}

#[test]
fn an_archive_on_more_than_one_disk_is_refused() {
    let built = two_members(Layout::Plain);
    assert_eq!(refusal(patched(built.bytes.clone(), built.end_record + 4, &[1, 0])), ArchiveError::SpansDisks);
    assert_eq!(refusal(patched(built.bytes.clone(), built.end_record + 8, &[1, 0])), ArchiveError::SpansDisks);
    assert_eq!(refusal(patched(built.bytes.clone(), built.central_entries[1] + 34, &[1, 0])), ArchiveError::SpansDisks);
    let zip64 = two_members(Layout::Zip64);
    assert_eq!(refusal(patched(zip64.bytes.clone(), zip64.end_record - 4, &[2, 0, 0, 0])), ArchiveError::SpansDisks);
    let record = zip64.zip64_end_record.unwrap();
    assert_eq!(refusal(patched(zip64.bytes, record + 16, &[1, 0, 0, 0])), ArchiveError::SpansDisks);
}

#[test]
fn corrupt_zip64_end_records_are_refused() {
    let built = two_members(Layout::Zip64);
    let record = built.zip64_end_record.unwrap();
    assert_eq!(refusal(patched(built.bytes.clone(), record, b"PK\x06\x07")), ArchiveError::CorruptZip64EndRecord);
    assert_eq!(refusal(patched(built.bytes.clone(), record + 4, &[45])), ArchiveError::CorruptZip64EndRecord);
    assert_eq!(refusal(patched(built.bytes.clone(), built.end_record - 12, &[0xFF; 8])), ArchiveError::CorruptZip64EndRecord);
    assert_eq!(refusal(patched(built.bytes, record + 40, &[1])), ArchiveError::DirectoryMisplaced);
}

#[test]
fn a_corrupt_central_directory_is_refused() {
    let built = two_members(Layout::Plain);
    assert_eq!(refusal(patched(built.bytes.clone(), built.central_entries[1], b"PK\x01\x01")), ArchiveError::CorruptDirectory);
    assert_eq!(refusal(patched(built.bytes.clone(), built.end_record + 8, &[3, 0, 3, 0])), ArchiveError::CorruptDirectory);
    assert_eq!(refusal(patched(built.bytes, built.central_entries[1] + 28, &[9, 0])), ArchiveError::CorruptDirectory);
}

#[test]
fn a_zip64_field_missing_a_deferred_value_is_refused() {
    let built = two_members(Layout::Zip64);
    let field_length = built.central_entries[0] + 46 + "one.json".len() + 2;
    assert_eq!(refusal(patched(built.bytes.clone(), field_length, &[16, 0])), ArchiveError::CorruptExtraField);
    assert_eq!(refusal(patched(built.bytes, field_length, &[40, 0])), ArchiveError::CorruptExtraField);
}

#[test]
fn entries_outside_the_narrow_set_are_refused() {
    let built = two_members(Layout::Plain);
    let flags = built.central_entries[1] + 8;
    assert_eq!(refusal(patched(built.bytes.clone(), flags, &[1, 0])), ArchiveError::Encrypted);
    assert_eq!(refusal(patched(built.bytes.clone(), flags, &[0x40, 0])), ArchiveError::Encrypted);
    assert_eq!(refusal(patched(built.bytes.clone(), flags, &[0, 0x20])), ArchiveError::Encrypted);
    assert_eq!(refusal(patched(built.bytes.clone(), flags, &[0x20, 0])), ArchiveError::PatchedData);
    assert_eq!(refusal(patched(built.bytes.clone(), flags + 2, &[12, 0])), ArchiveError::UnsupportedCompression(12));
    assert_eq!(refusal(patched(built.bytes, built.central_entries[0] + 6, &[64])), ArchiveError::UnsupportedVersion);
}

#[test]
fn a_stored_entry_whose_sizes_differ_is_refused() {
    let built = build(&[Member::stored("a", b"xyz")], Layout::Plain, b"");
    assert_eq!(refusal(patched(built.bytes, built.central_entries[0] + 24, &[4])), ArchiveError::SizeMismatch);
}

#[test]
fn names_the_reader_cannot_represent_are_refused() {
    let latin = Member { name: b"caf\xe9.json".to_vec(), data: b"{}".to_vec(), deflated: false, utf8_flag: false };
    assert_eq!(refusal(build(&[latin], Layout::Plain, b"").bytes), ArchiveError::UnrepresentableName);
    let broken = Member { name: b"caf\xc3.json".to_vec(), data: b"{}".to_vec(), deflated: false, utf8_flag: true };
    assert_eq!(refusal(build(&[broken], Layout::Plain, b"").bytes), ArchiveError::UnrepresentableName);
    assert_eq!(refusal(build(&[Member::stored("a\0.json", b"{}")], Layout::Plain, b"").bytes), ArchiveError::UnrepresentableName);
    let built = two_members(Layout::Zip64);
    let field_kind = built.central_entries[0] + 46 + "one.json".len();
    assert_eq!(refusal(patched(built.bytes, field_kind, &[0x75, 0x70])), ArchiveError::UnrepresentableName);
}

#[test]
fn two_entries_with_one_name_are_refused() {
    let members = [Member::stored("same.json", b"1"), Member::stored("same.json", b"2")];
    assert_eq!(refusal(build(&members, Layout::Plain, b"").bytes), ArchiveError::DuplicateName);
}

#[test]
fn entries_sharing_a_local_header_or_past_the_directory_overlap() {
    let built = two_members(Layout::Plain);
    let second_offset = built.central_entries[1] + 42;
    assert_eq!(refusal(patched(built.bytes.clone(), second_offset, &[0, 0, 0, 0])), ArchiveError::OverlappingEntries);
    let past_directory = (built.directory_offset as u32).to_le_bytes();
    assert_eq!(refusal(patched(built.bytes, second_offset, &past_directory)), ArchiveError::OverlappingEntries);
}
