//! Decodes JSON bytes as `json.loads` does: the encoding told from the first bytes, and a
//! surrogate read as itself.

use crate::python_text::utf8::decode_passing_surrogates;
use crate::python_text::wide_unicode::{decode_utf16_passing_surrogates, decode_utf32_passing_surrogates};

/// Decode JSON bytes in the encoding `json.detect_encoding` names. Takes the bytes. Returns the
/// code points, or the UnicodeDecodeError text.
pub fn decoded(bytes: &[u8]) -> Result<Vec<u32>, String> {
    let starts = |prefix: &[u8]| bytes.starts_with(prefix);
    if starts(&[0, 0, 0xfe, 0xff]) || starts(&[0xff, 0xfe, 0, 0]) {
        return decode_utf32_passing_surrogates(bytes, bytes[0] == 0, 4);
    }
    if starts(&[0xfe, 0xff]) || starts(&[0xff, 0xfe]) {
        return decode_utf16_passing_surrogates(bytes, bytes[0] == 0xfe, 2);
    }
    if starts(&[0xef, 0xbb, 0xbf]) {
        return decode_passing_surrogates(&bytes[3..]);
    }
    match bytes {
        [0, second, ..] if bytes.len() >= 4 => match second {
            0 => decode_utf32_passing_surrogates(bytes, true, 0),
            _ => decode_utf16_passing_surrogates(bytes, true, 0),
        },
        [_, 0, third, fourth, ..] => match (third, fourth) {
            (0, 0) => decode_utf32_passing_surrogates(bytes, false, 0),
            _ => decode_utf16_passing_surrogates(bytes, false, 0),
        },
        [0, _] => decode_utf16_passing_surrogates(bytes, true, 0),
        [_, 0] => decode_utf16_passing_surrogates(bytes, false, 0),
        _ => decode_passing_surrogates(bytes),
    }
}
