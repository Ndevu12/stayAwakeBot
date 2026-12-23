//! A stored file opened for reading: kept from one bulk read, or streamed by a git process of its own.

use std::io::{self, Cursor, Read};

use saw_platform::programs::streaming::Streaming;

/// A stored file being read.
pub enum Opened {
    Kept(Cursor<Vec<u8>>),
    Streamed(Streaming),
}

impl Opened {
    /// Tell whether every byte came: git ended well, or the bytes were already here.
    pub fn finished(self) -> bool {
        match self {
            Opened::Kept(_) => true,
            Opened::Streamed(stream) => stream.finished(),
        }
    }
}

impl Read for Opened {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        match self {
            Opened::Kept(bytes) => bytes.read(into),
            Opened::Streamed(stream) => stream.read(into),
        }
    }
}
