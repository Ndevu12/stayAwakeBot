//! Reads compressed data: raw deflate streams, zlib streams, and the CRC-32 zip entries carry.

pub mod bits;
pub mod crc32;
mod huffman;
pub mod inflate;
pub mod zlib;
