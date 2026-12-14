//! Builds ZIP archives byte by byte for the archive reader's tests, and records where each
//! structure sits for a test to corrupt one field.

use std::io::Write;

use flate2::Compression as Level;
use flate2::Crc;
use flate2::write::DeflateEncoder;

/// One member to write into an archive.
pub struct Member {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub deflated: bool,
    pub utf8_flag: bool,
}

impl Member {
    /// A stored member, flagged UTF-8 when its name is not ASCII.
    pub fn stored(name: &str, data: &[u8]) -> Member {
        Member { name: name.as_bytes().to_vec(), data: data.to_vec(), deflated: false, utf8_flag: !name.is_ascii() }
    }

    /// A deflated member, flagged UTF-8 when its name is not ASCII.
    pub fn deflated(name: &str, data: &[u8]) -> Member {
        Member { deflated: true, ..Member::stored(name, data) }
    }
}

/// How the archive records its sizes and offsets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// 32-bit fields throughout.
    Plain,
    /// Every central entry defers its sizes and offset to a ZIP64 extra field, and ZIP64 end
    /// records precede the end record.
    Zip64,
}

/// A built archive and the offsets of its structures. Each test file reads the offsets it corrupts.
#[allow(dead_code)]
pub struct Built {
    pub bytes: Vec<u8>,
    pub local_headers: Vec<usize>,
    pub central_entries: Vec<usize>,
    pub directory_offset: usize,
    pub zip64_end_record: Option<usize>,
    pub end_record: usize,
}

/// Write a little-endian number of the given width.
fn put(bytes: &mut Vec<u8>, value: u64, width: usize) {
    bytes.extend_from_slice(&value.to_le_bytes()[..width]);
}

/// Deflate bytes into a raw stream.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Level::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// The CRC-32 of bytes.
pub fn checksum(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

/// Build an archive of the members, in order, with the given layout and comment.
pub fn build(members: &[Member], layout: Layout, comment: &[u8]) -> Built {
    let mut bytes = Vec::new();
    let mut local_headers = Vec::new();
    let mut records = Vec::new();
    for member in members {
        let held = if member.deflated { deflate(&member.data) } else { member.data.clone() };
        let flags: u64 = if member.utf8_flag { 1 << 11 } else { 0 };
        let method: u64 = if member.deflated { 8 } else { 0 };
        local_headers.push(bytes.len());
        put(&mut bytes, 0x0403_4b50, 4);
        put(&mut bytes, 20, 2);
        put(&mut bytes, flags, 2);
        put(&mut bytes, method, 2);
        put(&mut bytes, 0, 4);
        put(&mut bytes, u64::from(checksum(&member.data)), 4);
        put(&mut bytes, held.len() as u64, 4);
        put(&mut bytes, member.data.len() as u64, 4);
        put(&mut bytes, member.name.len() as u64, 2);
        put(&mut bytes, 0, 2);
        bytes.extend_from_slice(&member.name);
        bytes.extend_from_slice(&held);
        records.push((flags, method, held.len() as u64));
    }
    let directory_offset = bytes.len();
    let mut central_entries = Vec::new();
    for ((member, (flags, method, held_length)), local_header) in members.iter().zip(records).zip(&local_headers) {
        central_entries.push(bytes.len());
        let deferred = layout == Layout::Zip64;
        let marker = |value: u64| if deferred { 0xFFFF_FFFF } else { value };
        put(&mut bytes, 0x0201_4b50, 4);
        put(&mut bytes, 45, 2);
        put(&mut bytes, 45, 2);
        put(&mut bytes, flags, 2);
        put(&mut bytes, method, 2);
        put(&mut bytes, 0, 4);
        put(&mut bytes, u64::from(checksum(&member.data)), 4);
        put(&mut bytes, marker(held_length), 4);
        put(&mut bytes, marker(member.data.len() as u64), 4);
        put(&mut bytes, member.name.len() as u64, 2);
        put(&mut bytes, if deferred { 28 } else { 0 }, 2);
        bytes.extend_from_slice(&[0; 10]);
        put(&mut bytes, marker(*local_header as u64), 4);
        bytes.extend_from_slice(&member.name);
        if deferred {
            put(&mut bytes, 0x0001, 2);
            put(&mut bytes, 24, 2);
            put(&mut bytes, member.data.len() as u64, 8);
            put(&mut bytes, held_length, 8);
            put(&mut bytes, *local_header as u64, 8);
        }
    }
    let directory_size = (bytes.len() - directory_offset) as u64;
    let count = members.len() as u64;
    let mut zip64_end_record = None;
    if layout == Layout::Zip64 {
        let record_offset = bytes.len();
        zip64_end_record = Some(record_offset);
        put(&mut bytes, 0x0606_4b50, 4);
        put(&mut bytes, 44, 8);
        put(&mut bytes, 45, 2);
        put(&mut bytes, 45, 2);
        put(&mut bytes, 0, 8);
        put(&mut bytes, count, 8);
        put(&mut bytes, count, 8);
        put(&mut bytes, directory_size, 8);
        put(&mut bytes, directory_offset as u64, 8);
        put(&mut bytes, 0x0706_4b50, 4);
        put(&mut bytes, 0, 4);
        put(&mut bytes, record_offset as u64, 8);
        put(&mut bytes, 1, 4);
    }
    let end_record = bytes.len();
    put(&mut bytes, 0x0605_4b50, 4);
    put(&mut bytes, 0, 4);
    put(&mut bytes, count, 2);
    put(&mut bytes, count, 2);
    put(&mut bytes, directory_size, 4);
    put(&mut bytes, directory_offset as u64, 4);
    put(&mut bytes, comment.len() as u64, 2);
    bytes.extend_from_slice(comment);
    Built { bytes, local_headers, central_entries, directory_offset, zip64_end_record, end_record }
}
