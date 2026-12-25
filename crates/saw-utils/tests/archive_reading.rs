//! Tests for reading archives the narrow reader accepts: stored and deflated entries, empty ones,
//! ZIP64 fields and end records, an archive comment and UTF-8 names, listed and read in directory
//! order, a large entry streamed in small reads.

mod support {
    pub mod zip_building;
}

use std::io::{Cursor, Read};

use saw_utils::archive::{Archive, Compression};
use support::zip_building::{Layout, Member, build};

/// Open an archive's bytes and read every entry. Returns each name with its bytes, in order.
fn read_all(bytes: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    let mut archive = Archive::open(Cursor::new(bytes)).unwrap();
    let names: Vec<String> = archive.entries().iter().map(|entry| entry.name().to_string()).collect();
    names
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            let mut data = Vec::new();
            archive.open_entry(index).unwrap().read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

/// A mix of stored, deflated and empty members.
fn mixed_members() -> Vec<Member> {
    vec![
        Member::deflated("b/GHSA-1.json", b"{\"id\": \"GHSA-1\"}"),
        Member::stored("a/MAL-2.json", b"{\"id\": \"MAL-2\"}"),
        Member::stored("empty-stored", b""),
        Member::deflated("empty-deflated", b""),
        Member::deflated("repeated.txt", &b"abc".repeat(5000)),
    ]
}

/// The names and bytes the mixed members hold.
fn expected_mixed() -> Vec<(String, Vec<u8>)> {
    mixed_members().into_iter().map(|member| (String::from_utf8(member.name).unwrap(), member.data)).collect()
}

#[test]
fn plain_archive_entries_read_back_in_directory_order() {
    assert_eq!(read_all(build(&mixed_members(), Layout::Plain, b"").bytes), expected_mixed());
}

#[test]
fn zip64_fields_and_end_records_read_back_the_same() {
    assert_eq!(read_all(build(&mixed_members(), Layout::Zip64, b"").bytes), expected_mixed());
}

#[test]
fn an_archive_comment_is_passed_over() {
    assert_eq!(read_all(build(&mixed_members(), Layout::Plain, b"exported by osv").bytes), expected_mixed());
    assert_eq!(read_all(build(&mixed_members(), Layout::Zip64, b"PK").bytes), expected_mixed());
}

#[test]
fn entries_report_their_compression_and_size() {
    let archive = Archive::open(Cursor::new(build(&mixed_members(), Layout::Zip64, b"").bytes)).unwrap();
    let described: Vec<(Compression, u64)> =
        archive.entries().iter().map(|entry| (entry.compression(), entry.uncompressed_size())).collect();
    assert_eq!(described, vec![(Compression::Deflated, 16), (Compression::Stored, 15), (Compression::Stored, 0),
                               (Compression::Deflated, 0), (Compression::Deflated, 15000)]);
}

#[test]
fn utf8_names_are_read_under_the_utf8_flag() {
    let members = vec![Member::stored("caf\u{e9}/\u{65e5}\u{672c}.json", b"{}"), Member::deflated("plain.json", b"[]")];
    let names: Vec<String> = read_all(build(&members, Layout::Plain, b"").bytes).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, vec!["caf\u{e9}/\u{65e5}\u{672c}.json".to_string(), "plain.json".to_string()]);
}

#[test]
fn an_empty_archive_lists_no_entries() {
    assert!(read_all(build(&[], Layout::Plain, b"").bytes).is_empty());
    assert!(read_all(build(&[], Layout::Zip64, b"").bytes).is_empty());
}

#[test]
fn a_large_entry_streams_in_small_reads() {
    let data: Vec<u8> = (0..400_000u32).flat_map(|number| number.to_le_bytes()).collect();
    let mut archive = Archive::open(Cursor::new(build(&[Member::deflated("big", &data)], Layout::Plain, b"").bytes)).unwrap();
    let mut reader = archive.open_entry(0).unwrap();
    let (mut streamed, mut chunk) = (Vec::new(), [0u8; 777]);
    loop {
        let arrived = reader.read(&mut chunk).unwrap();
        if arrived == 0 {
            break;
        }
        assert!(arrived <= chunk.len());
        streamed.extend_from_slice(&chunk[..arrived]);
    }
    assert_eq!(streamed, data);
}

#[test]
fn an_entry_can_be_read_again_and_out_of_order() {
    let mut archive = Archive::open(Cursor::new(build(&mixed_members(), Layout::Plain, b"").bytes)).unwrap();
    for index in [4, 0, 4, 1] {
        let mut data = Vec::new();
        archive.open_entry(index).unwrap().read_to_end(&mut data).unwrap();
        assert_eq!(data, expected_mixed()[index].1);
    }
}
