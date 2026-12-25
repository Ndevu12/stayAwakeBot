//! Tests for walking a byte stream in overlapping windows.

use std::io::{self, Read};

use saw_platform::files::windows;

/// A reader that is interrupted before each of its reads, then stops with an error at its end.
struct Interrupted {
    bytes: Vec<u8>,
    position: usize,
    interrupt_next: bool,
    error_at_end: bool,
}

impl Read for Interrupted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupt_next = !self.interrupt_next;
        if self.interrupt_next {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let left = &self.bytes[self.position..];
        if left.is_empty() && self.error_at_end {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let read = left.len().min(buffer.len()).min(3);
        buffer[..read].copy_from_slice(&left[..read]);
        self.position += read;
        Ok(read)
    }
}

fn interrupted(bytes: &[u8], error_at_end: bool) -> Interrupted {
    Interrupted { bytes: bytes.to_vec(), position: 0, interrupt_next: false, error_at_end }
}

#[test]
fn an_interrupted_read_is_read_again() {
    let bytes = b"one\ntwo\nthree\nfour\n";
    let (found, stopped) = windows(&mut interrupted(bytes, false), bytes.len() as u64, 8, 2);
    assert!(stopped.is_none());
    let (expected, _) = windows(&mut &bytes[..], bytes.len() as u64, 8, 2);
    assert_eq!(found, expected);
}

#[test]
fn the_windows_read_before_an_error_are_kept() {
    let bytes = b"one\ntwo\nthree\nfour\n";
    let (found, stopped) = windows(&mut interrupted(bytes, true), bytes.len() as u64 + 8, 8, 2);
    assert_eq!(stopped.map(|error| error.kind()), Some(io::ErrorKind::InvalidData));
    assert!(!found.is_empty());
    assert_eq!(found[0].bytes, b"one\ntwo\n");
}
