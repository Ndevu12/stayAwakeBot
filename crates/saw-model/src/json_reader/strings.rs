//! Reads a JSON string as main's JSON scanner does in strict mode.

use crate::python_text::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use super::JsonError;

fn hex_value(point: u32) -> Option<u32> {
    char::from_u32(point).and_then(|ch| ch.to_digit(16)).filter(|_| point < 0x80)
}

/// Read four hex digits. Takes the code points and where they start. Returns their value, or
/// None when one is not a hex digit.
fn four_hex(points: &[u32], at: usize) -> Option<u32> {
    points[at..at + 4].iter().try_fold(0, |value, point| Some((value << 4) | hex_value(*point)?))
}

/// Read a string whose opening quote is just before a position. Takes the code points and the
/// position. Returns the text and the position after the closing quote, or the error.
pub fn scan_string(points: &[u32], start: usize) -> Result<(SurrogateText, usize), JsonError> {
    let begin = start - 1;
    let length = points.len();
    let mut text = SurrogateTextBuilder::default();
    let mut end = start;
    loop {
        let mut next = end;
        while next < length && points[next] != 0x22 && points[next] != 0x5c {
            if points[next] <= 0x1f {
                return Err(JsonError::decode("Invalid control character at", points, next));
            }
            next += 1;
        }
        if next == length {
            return Err(JsonError::decode("Unterminated string starting at", points, begin));
        }
        for point in &points[end..next] {
            text.push_code_point(*point);
        }
        if points[next] == 0x22 {
            return Ok((text.finish(), next + 1));
        }
        next += 1;
        if next == length {
            return Err(JsonError::decode("Unterminated string starting at", points, begin));
        }
        if points[next] != 0x75 {
            end = next + 1;
            let replacement = match points[next] {
                0x22 | 0x5c | 0x2f => points[next],
                0x62 => 0x08,
                0x66 => 0x0c,
                0x6e => 0x0a,
                0x72 => 0x0d,
                0x74 => 0x09,
                _ => return Err(JsonError::decode("Invalid \\escape", points, end - 2)),
            };
            text.push_code_point(replacement);
            continue;
        }
        next += 1;
        end = next + 4;
        if end > length {
            return Err(JsonError::decode("Invalid \\uXXXX escape", points, next - 1));
        }
        let invalid = |end: usize| JsonError::decode("Invalid \\uXXXX escape", points, end - 5);
        let mut code = four_hex(points, next).ok_or_else(|| invalid(end))?;
        if (0xd800..0xdc00).contains(&code) && end + 6 < length && points[end] == 0x5c && points[end + 1] == 0x75 {
            let low = four_hex(points, end + 2).ok_or_else(|| invalid(end + 6))?;
            if (0xdc00..0xe000).contains(&low) {
                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                end += 6;
            }
        }
        text.push_code_point(code);
    }
}
