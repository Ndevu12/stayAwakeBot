//! Reads bytes as Python's `surrogateescape` error handler reads them, and writes them back: each
//! byte that is not part of valid UTF-8 is kept as the lone surrogate U+DC80 to U+DCFF, so a name
//! that is not UTF-8 survives the round trip byte for byte.

use crate::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

/// The first lone surrogate a byte past ASCII is kept as.
const ESCAPED_BYTES: u32 = 0xDC00;

/// Decode bytes as Python's `bytes.decode("utf-8", "surrogateescape")` does. Takes the bytes.
/// Returns the text, each byte of an invalid sequence kept as its own lone surrogate.
pub fn decoded(bytes: &[u8]) -> SurrogateText {
    let mut text = SurrogateTextBuilder::default();
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                text.push_str(valid);
                break;
            }
            Err(error) => {
                let (valid, after) = rest.split_at(error.valid_up_to());
                text.push_str(std::str::from_utf8(valid).unwrap_or_default());
                let invalid = error.error_len().unwrap_or(after.len());
                for byte in &after[..invalid] {
                    text.push_code_point(ESCAPED_BYTES + u32::from(*byte));
                }
                rest = &after[invalid..];
            }
        }
    }
    text.finish()
}

/// Encode text as Python's `str.encode("utf-8", "surrogateescape")` does. Takes the text. Returns
/// its bytes, or None when it holds a lone surrogate that stands for no byte, where Python raises.
pub fn encoded(text: &SurrogateText) -> Option<Vec<u8>> {
    if let Some(text) = text.as_str() {
        return Some(text.as_bytes().to_vec());
    }
    let mut bytes = Vec::new();
    for point in text.code_points() {
        match char::from_u32(point) {
            Some(character) => bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes()),
            None if (ESCAPED_BYTES + 0x80..=ESCAPED_BYTES + 0xFF).contains(&point) => bytes.push((point - ESCAPED_BYTES) as u8),
            None => return None,
        }
    }
    Some(bytes)
}
