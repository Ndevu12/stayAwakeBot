//! Reading compressed data: every kind of deflate block, zlib's header and checksum, a stream that
//! is cut short or damaged, and the CRC-32 zip entries carry.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::write::{DeflateEncoder, ZlibEncoder};
use saw_utils::compression::crc32::Crc32;
use saw_utils::compression::inflate::Inflater;
use saw_utils::compression::zlib::ZlibReader;

fn deflated(bytes: &[u8], level: u32) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(level));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn zlibbed(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn text(size: usize) -> Vec<u8> {
    (0..size).map(|at| b"the quick brown fox jumps over a lazy dog\n"[(at * 7 + at / 13) % 42]).collect()
}

#[test]
fn stored_fixed_and_coded_blocks_give_the_bytes_and_use_the_whole_stream() {
    for (bytes, level) in [(text(70_000), 0), (b"short".to_vec(), 9), (text(300_000), 9), (Vec::new(), 6)] {
        let mut stream = deflated(&bytes, level);
        let length = stream.len() as u64;
        stream.extend(b"bytes after the stream");
        let mut inflater = Inflater::new(stream.as_slice());
        let mut out = Vec::new();
        inflater.read_to_end(&mut out).unwrap();
        assert_eq!(out, bytes, "level {level}");
        assert_eq!(inflater.total_in(), length, "level {level}");
    }
}

#[test]
fn a_zlib_stream_is_read_and_one_with_a_wrong_checksum_or_header_fails_and_stays_failed() {
    let object = b"blob 11\0hello world".to_vec();
    let stream = zlibbed(&object);
    let mut out = Vec::new();
    ZlibReader::new(stream.as_slice()).read_to_end(&mut out).unwrap();
    assert_eq!(out, object);

    let mut wrong_sum = stream.clone();
    *wrong_sum.last_mut().unwrap() ^= 1;
    let mut reader = ZlibReader::new(wrong_sum.as_slice());
    assert!(reader.read_to_end(&mut Vec::new()).is_err());
    assert!(reader.read(&mut [0; 16]).is_err());

    let mut wrong_header = stream;
    wrong_header[1] ^= 1;
    assert!(ZlibReader::new(wrong_header.as_slice()).read_to_end(&mut Vec::new()).is_err());
}

#[test]
fn a_stream_cut_short_or_reaching_before_its_start_fails_and_stays_failed() {
    let stream = deflated(&text(5_000), 9);
    let mut inflater = Inflater::new(&stream[..stream.len() / 2]);
    assert!(inflater.read_to_end(&mut Vec::new()).is_err());
    assert!(inflater.read(&mut [0; 16]).is_err());

    let copy_before_the_start = [0b0000_0011u8, 0b0000_0010, 0x00];
    assert!(Inflater::new(copy_before_the_start.as_slice()).read_to_end(&mut Vec::new()).is_err());
    let block_of_no_kind = [0b0000_0111u8];
    assert!(Inflater::new(block_of_no_kind.as_slice()).read_to_end(&mut Vec::new()).is_err());
}

#[test]
fn the_checksum_of_the_check_string_is_the_published_one() {
    let mut whole = Crc32::new();
    whole.update(b"123456789");
    assert_eq!(whole.sum(), 0xcbf4_3926);
    let mut in_parts = Crc32::new();
    in_parts.update(b"1234");
    in_parts.update(b"56789");
    assert_eq!(in_parts.sum(), whole.sum());
    assert_eq!(Crc32::new().sum(), 0);
}
