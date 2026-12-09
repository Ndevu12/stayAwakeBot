//! Writes why bytes are not UTF-8, as Python's UTF-8 decoder writes it.

/// Find the first place bytes are not UTF-8. Takes the bytes. Returns the text of the
/// UnicodeDecodeError Python raises, or None when the bytes are UTF-8.
pub fn decode_error_text(bytes: &[u8]) -> Option<String> {
    let mut start = 0;
    while start < bytes.len() {
        match sequence_at(&bytes[start..]) {
            Sequence::Valid(length) => start += length,
            Sequence::Invalid(length, reason) => return Some(error_text(bytes, start, start + length, reason)),
        }
    }
    None
}

enum Sequence {
    Valid(usize),
    Invalid(usize, &'static str),
}

/// Read the sequence that starts the bytes. Takes them. Returns its length, or the length of
/// the bad part and why it is bad.
fn sequence_at(bytes: &[u8]) -> Sequence {
    let first = bytes[0];
    let (length, second_range) = match first {
        0x00..=0x7f => return Sequence::Valid(1),
        0xc2..=0xdf => (2, 0x80..=0xbf),
        0xe0 => (3, 0xa0..=0xbf),
        0xed => (3, 0x80..=0x9f),
        0xe1..=0xef => (3, 0x80..=0xbf),
        0xf0 => (4, 0x90..=0xbf),
        0xf4 => (4, 0x80..=0x8f),
        0xf1..=0xf3 => (4, 0x80..=0xbf),
        _ => return Sequence::Invalid(1, "invalid start byte"),
    };
    for (offset, byte) in bytes.iter().enumerate().take(length).skip(1) {
        let allowed = if offset == 1 { second_range.contains(byte) } else { (0x80..=0xbf).contains(byte) };
        if !allowed {
            return Sequence::Invalid(offset, "invalid continuation byte");
        }
    }
    if bytes.len() < length {
        return Sequence::Invalid(bytes.len(), "unexpected end of data");
    }
    Sequence::Valid(length)
}

fn error_text(bytes: &[u8], start: usize, end: usize, reason: &str) -> String {
    if end - start == 1 {
        format!("'utf-8' codec can't decode byte 0x{:02x} in position {start}: {reason}", bytes[start])
    } else {
        format!("'utf-8' codec can't decode bytes in position {start}-{}: {reason}", end - 1)
    }
}
