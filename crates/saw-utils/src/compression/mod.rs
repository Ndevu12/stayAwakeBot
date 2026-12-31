//! Reads and writes compressed data: raw deflate streams, zlib streams, and the checksums they carry.

pub mod adler32;
mod bit_writer;
mod block_writing;
pub mod bits;
pub mod code_lengths;
pub mod crc32;
pub mod deflate;
pub mod format;
mod huffman;
pub mod inflate;
pub mod zlib;
