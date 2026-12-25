//! Decodes UTF-16 and UTF-32 as Python's codecs do with the surrogatepass handler.

use super::utf8::error_text;

/// Decode UTF-16 units, a lone surrogate read as itself. Takes the bytes, whether the units are
/// big-endian and how many leading bytes the byte order mark takes. Returns the code points, or
/// the UnicodeDecodeError text.
pub fn decode_utf16_passing_surrogates(bytes: &[u8], big_endian: bool, skip: usize) -> Result<Vec<u32>, String> {
    let codec = if big_endian { "utf-16-be" } else { "utf-16-le" };
    let unit_at = |at: usize| {
        let pair = [bytes[at], bytes[at + 1]];
        u32::from(if big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) })
    };
    let mut points = Vec::with_capacity(bytes.len() / 2);
    let mut at = skip;
    while at < bytes.len() {
        if bytes.len() - at < 2 {
            return Err(error_text(codec, bytes, at, bytes.len(), "truncated data"));
        }
        let unit = unit_at(at);
        let low = (bytes.len() - at >= 4).then(|| unit_at(at + 2)).filter(|low| (0xdc00..0xe000).contains(low));
        match low {
            Some(low) if (0xd800..0xdc00).contains(&unit) => {
                points.push(0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
                at += 4;
            }
            _ => {
                points.push(unit);
                at += 2;
            }
        }
    }
    Ok(points)
}

/// Decode UTF-32 units, a surrogate read as itself. Takes the bytes, whether the units are
/// big-endian and how many leading bytes the byte order mark takes. Returns the code points, or
/// the UnicodeDecodeError text.
pub fn decode_utf32_passing_surrogates(bytes: &[u8], big_endian: bool, skip: usize) -> Result<Vec<u32>, String> {
    let codec = if big_endian { "utf-32-be" } else { "utf-32-le" };
    let mut points = Vec::with_capacity(bytes.len() / 4);
    let mut at = skip;
    while at < bytes.len() {
        if bytes.len() - at < 4 {
            return Err(error_text(codec, bytes, at, bytes.len(), "truncated data"));
        }
        let quad = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        let point = if big_endian { u32::from_be_bytes(quad) } else { u32::from_le_bytes(quad) };
        if point > 0x10ffff {
            return Err(error_text(codec, bytes, at, at + 4, "code point not in range(0x110000)"));
        }
        points.push(point);
        at += 4;
    }
    Ok(points)
}
