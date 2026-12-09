//! Moves through text one code point at a time, and answers the positions and character runs the
//! instructions ask about. The text is generalized UTF-8: UTF-8 in which a lone surrogate is the
//! three bytes `ED A0..BF 80..BF`.

use std::io::BufRead;

use crate::characters::is_word;

use super::{Machine, Stop};
use crate::patterns::program::{Position, Unit};

/// Return the code point at a byte position. Takes the text and the position. Returns it with its
/// length in bytes, or None at the end.
pub(super) fn point_at(text: &[u8], at: usize) -> Option<(u32, usize)> {
    let lead = *text.get(at)?;
    let (length, bits) = match lead {
        0x00..=0x7f => return Some((u32::from(lead), 1)),
        0xc0..=0xdf => (2, 0x1f),
        0xe0..=0xef => (3, 0x0f),
        _ => (4, 0x07),
    };
    let rest = text.get(at + 1..at + length)?;
    Some((rest.iter().fold(u32::from(lead & bits), |point, byte| (point << 6) | u32::from(byte & 0x3f)), length))
}

/// Return the byte position after the code point at a position. Takes the text and the position.
/// Returns the next position, the end itself at the end.
pub(super) fn next_boundary(text: &[u8], at: usize) -> usize {
    point_at(text, at).map_or(at, |(_, length)| at + length)
}

/// Return the byte position of the code point before a position. Takes the text and the position,
/// after the start. Returns the position.
pub(super) fn previous_boundary(text: &[u8], at: usize) -> usize {
    let mut at = at.saturating_sub(1);
    while at > 0 && (0x80..=0xbf).contains(&text[at]) {
        at -= 1;
    }
    at
}

/// Return the code point before a position. Takes the text and the position. Returns it, or None
/// at the start.
pub(super) fn point_before(text: &[u8], at: usize) -> Option<u32> {
    if at == 0 {
        return None;
    }
    point_at(text, previous_boundary(text, at)).map(|(point, _)| point)
}

/// Step back a number of code points. Takes the text, the position and the count. Returns the
/// position reached, or None when the text holds fewer code points before the position.
pub(super) fn back_by(text: &[u8], at: usize, count: usize) -> Option<usize> {
    let mut at = at;
    for _ in 0..count {
        if at == 0 {
            return None;
        }
        at = previous_boundary(text, at);
    }
    Some(at)
}

/// Find the first place a byte sits, from a position. Takes the text, the position and the byte.
/// Returns its position, or None when the text does not hold it there.
fn find_byte(text: &[u8], from: usize, wanted: u8) -> Option<usize> {
    let mut rest = text.get(from..)?;
    let passed = rest.skip_until(wanted).ok()?;
    (passed > 0 && text[from + passed - 1] == wanted).then(|| from + passed - 1)
}

/// Find the first place a byte sequence starts, from a position. Takes the text, the position and
/// the sequence. Returns its byte position, or None when the text does not hold it.
pub(super) fn find_bytes(text: &[u8], from: usize, wanted: &[u8]) -> Option<usize> {
    let (&first, rest) = wanted.split_first()?;
    let mut at = from;
    while let Some(start) = find_byte(text, at, first) {
        if text[start + 1..].starts_with(rest) {
            return Some(start);
        }
        at = start + 1;
    }
    None
}

/// Write code points as generalized UTF-8. Takes them. Returns the bytes, or the first code point
/// past U+10FFFF.
pub(crate) fn generalized_utf8(points: &[u32]) -> Result<Vec<u8>, u32> {
    let mut bytes = Vec::with_capacity(points.len());
    for &point in points {
        match char::from_u32(point) {
            Some(ch) => bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
            None if (0xd800..0xe000).contains(&point) => {
                bytes.extend_from_slice(&[0xed, 0x80 | ((point >> 6) & 0x3f) as u8, 0x80 | (point & 0x3f) as u8]);
            }
            None => return Err(point),
        }
    }
    Ok(bytes)
}

fn word(point: Option<u32>, unicode: bool) -> bool {
    point.and_then(char::from_u32).is_some_and(|ch| if unicode { is_word(ch) } else { ch.is_ascii_alphanumeric() || ch == '_' })
}

impl Machine<'_, '_> {
    /// Tell whether a position is one an instruction accepts. Takes the position kind and the byte
    /// position. Returns the answer.
    pub(super) fn at_position(&self, position: Position, ptr: usize) -> bool {
        let (bytes, end) = (self.text, self.text.len());
        let around = |unicode| {
            let before = word(point_before(bytes, ptr), unicode);
            (before, word(point_at(bytes, ptr).map(|(point, _)| point), unicode))
        };
        match position {
            Position::Beginning => ptr == 0,
            Position::BeginningOfLine => ptr == 0 || bytes[ptr - 1] == b'\n',
            Position::End => ptr == end || (ptr + 1 == end && bytes[ptr] == b'\n'),
            Position::EndOfLine => ptr == end || bytes[ptr] == b'\n',
            Position::EndOfText => ptr == end,
            Position::Boundary { unicode } => {
                let (before, here) = around(unicode);
                end > 0 && before != here
            }
            Position::NonBoundary { unicode } => {
                let (before, here) = around(unicode);
                before == here
            }
        }
    }

    /// Count how many code points in a row pass a test, as `_sre`'s count does. Takes the test, the
    /// byte position and the most to count. Returns the count and the position after them, or why
    /// the budget ran out.
    pub(super) fn count_units(&mut self, unit: &Unit, mut ptr: usize, most: u64) -> Result<(u64, usize), Stop> {
        let mut count = 0;
        while count < most {
            let Some((point, length)) = point_at(self.text, ptr) else { break };
            if !unit.matches(point) {
                break;
            }
            self.tick()?;
            ptr += length;
            count += 1;
        }
        Ok((count, ptr))
    }
}
