//! Decodes base64 as Python's `binascii.a2b_base64` decodes it when not strict.

/// Decode base64 as Python 3.13's `base64.decodebytes` does: characters outside the alphabet
/// skipped, and the data ended at a full padding with no data after it. Takes the ASCII bytes.
/// Returns the data, or the binascii error's text.
pub fn decode_base64(ascii: &[u8]) -> Result<Vec<u8>, String> {
    let (mut data, mut quad_position, mut left, mut pads) = (Vec::new(), 0u32, 0u32, 0u32);
    let last_data = ascii.iter().rposition(|byte| byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/');
    for (index, byte) in ascii.iter().enumerate() {
        if *byte == b'=' {
            if quad_position >= 2 {
                pads += 1;
                if quad_position + pads >= 4 && last_data.is_none_or(|last| last < index) {
                    return Ok(data);
                }
            }
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        pads = 0;
        match quad_position {
            0 => left = value,
            1 => {
                data.push(((left << 2) | (value >> 4)) as u8);
                left = value & 0x0f;
            }
            2 => {
                data.push(((left << 4) | (value >> 2)) as u8);
                left = value & 0x03;
            }
            _ => {
                data.push(((left << 6) | value) as u8);
                left = 0;
            }
        }
        quad_position = (quad_position + 1) % 4;
    }
    match quad_position {
        0 => Ok(data),
        1 => Err(format!(
            "Invalid base64-encoded string: number of data characters ({}) cannot be 1 more than a multiple of 4",
            data.len() / 3 * 4 + 1
        )),
        _ => Err("Incorrect padding".to_string()),
    }
}

/// The standard base64 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes in the standard base64 alphabet, padded with `=`, empty for no bytes.
pub fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let joined = chunk.iter().enumerate().fold(0u32, |joined, (at, byte)| joined | (u32::from(*byte) << (16 - 8 * at)));
        for (position, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if position <= chunk.len() { char::from(ALPHABET[(joined >> shift & 63) as usize]) } else { '=' });
        }
    }
    out
}
