//! Writing compressed data: every stream reads back the same through an independent reader and saw's
//! own, codes stay within the format's limits, and nothing is larger than the replaced crate gives.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use saw_utils::compression::adler32::Adler32;
use saw_utils::compression::code_lengths::{canonical_codes, limited_lengths};
use saw_utils::compression::format::MAX_CODE_BITS;
use saw_utils::compression::zlib::{ZlibReader, ZlibWriter};

const STORED: u8 = 0;
const FIXED: u8 = 1;
const CODED: u8 = 2;

fn written_in_pieces(bytes: &[u8], piece: usize) -> Vec<u8> {
    let mut writer = ZlibWriter::new(Vec::new());
    bytes.chunks(piece.max(1)).for_each(|chunk| writer.write_all(chunk).unwrap());
    writer.finish().unwrap()
}

fn written(bytes: &[u8]) -> Vec<u8> {
    written_in_pieces(bytes, bytes.len())
}

fn reference(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(1));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn noise(size: usize, mut state: u64) -> Vec<u8> {
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn text(size: usize) -> Vec<u8> {
    (0..size).map(|at| b"the quick brown fox jumps over a lazy dog\n"[(at * 7 + at / 13) % 42]).collect()
}

fn fibonacci(count: usize) -> Vec<u32> {
    let (mut counts, mut pair) = (Vec::new(), (1, 1));
    for _ in 0..count {
        counts.push(pair.0);
        pair = (pair.1, pair.0 + pair.1);
    }
    counts
}

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    let mut edge = noise(32_768, 3);
    edge.extend_from_within(..300);
    edge.extend(noise(1, 5));
    edge.extend_from_within(300..600);
    vec![
        ("nothing", Vec::new()),
        ("a word", b"short".to_vec()),
        ("text across blocks", text(300_000)),
        ("noise across blocks", noise(200_000, 1)),
        ("one byte repeated", vec![b'a'; 100_000]),
        ("every byte value", (0..=255u8).cycle().take(70_000).collect()),
        ("copies at the window's far edge", edge),
    ]
}

#[test]
fn every_stream_reads_back_the_same_through_an_independent_reader_and_saw_s_own() {
    for (name, bytes) in inputs() {
        for piece in [bytes.len(), 1, 7, 4_096, 70_000] {
            let stream = written_in_pieces(&bytes, piece);
            assert_eq!(stream[..2], [0x78, 0x01], "{name}");
            let (mut independent, mut own) = (Vec::new(), Vec::new());
            ZlibDecoder::new(stream.as_slice()).read_to_end(&mut independent).unwrap_or_else(|error| panic!("{name} in pieces of {piece}: {error}"));
            ZlibReader::new(stream.as_slice()).read_to_end(&mut own).unwrap();
            assert!(independent == bytes && own == bytes, "{name} in pieces of {piece}");
        }
    }
}

#[test]
fn each_kind_of_block_is_written_where_it_is_smallest() {
    let first_block = |bytes: &[u8]| written(bytes)[2] >> 1 & 3;
    assert_eq!(first_block(&noise(1_000, 9)), STORED);
    assert_eq!(first_block(b"short"), FIXED);
    assert_eq!(first_block(&text(10_000)), CODED);
}

/// Source files of the compression module, as text alike to what a copied store holds.
const SOURCE_FILES: [&[u8]; 6] = [
    include_bytes!("../src/compression/deflate.rs"),
    include_bytes!("../src/compression/block_writing.rs"),
    include_bytes!("../src/compression/code_lengths.rs"),
    include_bytes!("../src/compression/inflate.rs"),
    include_bytes!("../src/compression/huffman.rs"),
    include_bytes!("../src/compression/zlib.rs"),
];

#[test]
fn nothing_comes_out_larger_than_the_replaced_crate_gives_at_the_copied_store_s_level() {
    let mut cases = inputs();
    cases.extend(SOURCE_FILES.iter().map(|bytes| ("a source file", bytes.to_vec())));
    for (name, bytes) in cases {
        let (own, replaced) = (written(&bytes).len(), reference(&bytes).len());
        assert!(own <= replaced, "{name}: {own} bytes where the replaced crate gives {replaced}");
    }
}

#[test]
fn the_checksum_is_adler_32_however_the_bytes_are_given() {
    let mut sum = Adler32::new();
    sum.update(b"Wikipedia");
    assert_eq!(sum.sum(), 0x11e6_0398);
    let bytes = vec![0xff; 100_000];
    let mut pieces = Adler32::new();
    bytes.chunks(333).for_each(|chunk| pieces.update(chunk));
    let trailer = reference(&bytes);
    assert_eq!(pieces.sum().to_be_bytes(), trailer[trailer.len() - 4..]);
}

#[test]
fn codes_built_from_the_most_skewed_counts_stay_within_the_limit_and_use_every_code() {
    for (counts, most_bits) in [(fibonacci(30), MAX_CODE_BITS), (fibonacci(19), 7), (vec![0, 5, 0], MAX_CODE_BITS), (vec![0; 4], 7)] {
        let lengths = limited_lengths(&counts, most_bits);
        let coded: Vec<usize> = (0..counts.len()).filter(|symbol| lengths[*symbol] > 0).collect();
        assert!(coded.len() >= 2 && lengths.iter().all(|length| usize::from(*length) <= most_bits), "{counts:?}");
        let space: u64 = coded.iter().map(|symbol| 1u64 << (most_bits - usize::from(lengths[*symbol]))).sum();
        assert_eq!(space, 1 << most_bits, "{counts:?} gives {lengths:?}");
        assert!(coded.iter().all(|one| coded.iter().all(|other| counts[*one] <= counts[*other] || lengths[*one] <= lengths[*other])), "{lengths:?}");
    }
    assert_eq!(canonical_codes(&[2, 1, 3, 3]), [0b01, 0b0, 0b011, 0b111]);
}
