//! Decodes UTF-8 and writes why bytes are not UTF-8, as Python's UTF-8 decoder does.

/// Find the first place bytes are not UTF-8. Takes the bytes. Returns the text of the
/// UnicodeDecodeError Python raises, or None when the bytes are UTF-8.
pub fn decode_error_text(bytes: &[u8]) -> Option<String> {
    let mut start = 0;
    while start < bytes.len() {
        match sequence_at(&bytes[start..]) {
            Sequence::Valid(length) => start += length,
            Sequence::Invalid(length, reason) => return Some(error_text("utf-8", bytes, start, start + length, reason)),
        }
    }
    None
}

/// Decode UTF-8 as Python's decoder does with the surrogatepass handler: an encoded surrogate
/// read as itself. Takes the bytes. Returns the code points, or the UnicodeDecodeError text.
pub fn decode_passing_surrogates(bytes: &[u8]) -> Result<Vec<u32>, String> {
    let mut points = Vec::with_capacity(bytes.len());
    let mut start = 0;
    while start < bytes.len() {
        match sequence_at(&bytes[start..]) {
            Sequence::Valid(length) => {
                points.push(code_point(&bytes[start..start + length]));
                start += length;
            }
            Sequence::Invalid(length, reason) => match bytes[start..] {
                [0xed, second @ 0xa0..=0xbf, third @ 0x80..=0xbf, ..] => {
                    points.push(0xd000 | (u32::from(second & 0x3f) << 6) | u32::from(third & 0x3f));
                    start += 3;
                }
                _ => return Err(error_text("utf-8", bytes, start, start + length, reason)),
            },
        }
    }
    Ok(points)
}

/// Drop what Python's incremental UTF-8 decoder holds back at the end of its input until more comes:
/// a last character whose bytes so far are valid but stop short, or the first two bytes of an
/// encoded surrogate, which it holds as well. Takes the bytes. Returns the bytes before them, or all
/// of them.
pub fn without_unfinished_character(bytes: &[u8]) -> &[u8] {
    if let [before @ .., 0xED, 0xA0..=0xBF] = bytes {
        return before;
    }
    let earliest = bytes.len().saturating_sub(3);
    let Some(start) = (earliest..bytes.len()).rev().find(|&index| bytes[index] >= 0xC0) else { return bytes };
    match std::str::from_utf8(&bytes[start..]) {
        Err(error) if error.valid_up_to() == 0 && error.error_len().is_none() => &bytes[..start],
        _ => bytes,
    }
}

/// Read the code point of one valid sequence. Takes its bytes. Returns the code point.
fn code_point(sequence: &[u8]) -> u32 {
    let lead_bits = match sequence.len() {
        1 => 0x7f,
        2 => 0x1f,
        3 => 0x0f,
        _ => 0x07,
    };
    sequence[1..].iter().fold(u32::from(sequence[0] & lead_bits), |point, byte| (point << 6) | u32::from(byte & 0x3f))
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

/// Write a UnicodeDecodeError as Python writes it. Takes the codec's name, the bytes, the bad
/// part's bounds and the reason. Returns the text.
pub fn error_text(codec: &str, bytes: &[u8], start: usize, end: usize, reason: &str) -> String {
    if end - start == 1 {
        format!("'{codec}' codec can't decode byte 0x{:02x} in position {start}: {reason}", bytes[start])
    } else {
        format!("'{codec}' codec can't decode bytes in position {start}-{}: {reason}", end - 1)
    }
}
