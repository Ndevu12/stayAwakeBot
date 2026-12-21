//! Holds a file's bytes as text, each byte that is not UTF-8 standing as its own private-use
//! character found nowhere else in the file.

use std::collections::{BTreeSet, HashMap, HashSet};

use saw_utils::encodings::surrogate_escape::decoded;

const STAND_IN_POINTS: std::ops::Range<u32> = 0xF0000..0x110000;
const ESCAPED_BYTES: std::ops::RangeInclusive<u32> = 0xDC80..=0xDCFF;

/// A file's text with stand-ins for its raw bytes, and the byte each stand-in is.
pub struct StandInText {
    pub text: String,
    raw_byte_of: HashMap<char, u8>,
}

impl StandInText {
    /// Read bytes as text, None when too few unused characters are left to stand in for raw bytes.
    pub fn of_bytes(bytes: &[u8]) -> Option<StandInText> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return Some(StandInText { text: text.into(), raw_byte_of: HashMap::new() });
        }
        let points: Vec<u32> = decoded(bytes).code_points();
        let raw: BTreeSet<u32> = points.iter().copied().filter(|point| ESCAPED_BYTES.contains(point)).collect();
        let mut taken: HashSet<char> = points.iter().filter_map(|point| char::from_u32(*point)).collect();
        taken.extend(escaped_pairs(&points));
        let mut free = STAND_IN_POINTS.filter_map(char::from_u32).filter(|ch| !taken.contains(ch));
        let mut stand_in_for = HashMap::new();
        for point in &raw {
            stand_in_for.insert(*point, free.next()?);
        }
        let text = points.iter().map(|point| char::from_u32(*point).unwrap_or_else(|| stand_in_for[point])).collect();
        let raw_byte_of = stand_in_for.into_iter().map(|(point, stand_in)| (stand_in, (point - 0xDC00) as u8)).collect();
        Some(StandInText { text, raw_byte_of })
    }

    /// The bytes of text written with these stand-ins, each stand-in its raw byte again.
    pub fn bytes_of(&self, text: &str) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(text.len());
        for ch in text.chars() {
            match self.raw_byte_of.get(&ch) {
                Some(byte) => bytes.push(*byte),
                None => bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
        bytes
    }
}

/// The characters past the first plane that `\uXXXX\uXXXX` escape pairs in the text spell.
fn escaped_pairs(points: &[u32]) -> Vec<char> {
    let unit_at = |at: usize| -> Option<u32> {
        if points.get(at) != Some(&u32::from('\\')) || points.get(at + 1) != Some(&u32::from('u')) {
            return None;
        }
        let digits: String = points.get(at + 2..at + 6)?.iter().filter_map(|point| char::from_u32(*point)).collect();
        if digits.len() != 4 { None } else { u32::from_str_radix(&digits, 16).ok() }
    };
    let mut found = Vec::new();
    for at in 0..points.len() {
        if let (Some(high @ 0xD800..=0xDBFF), Some(low @ 0xDC00..=0xDFFF)) = (unit_at(at), unit_at(at + 6)) {
            found.extend(char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)));
        }
    }
    found
}
