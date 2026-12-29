//! Compares a stored name outside UTF-8 the way git on Windows writes it on a disk that ignores letter case.

use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The lowest byte outside UTF-8 that git on Windows writes in the character of its number, each lower one in two hex digits.
const FIRST_WRITTEN_AS_ITSELF: u8 = 0xa0;

/// Starts the key of a name outside UTF-8 and marks a half of a pair written alone in it, a character no stored name holds.
const OUTSIDE_UTF8: char = '\0';

/// The halves that open a pair of UTF-16, and the halves that close one.
const OPENING_HALVES: std::ops::RangeInclusive<u32> = 0xd800..=0xdbff;
const CLOSING_HALVES: std::ops::RangeInclusive<u32> = 0xdc00..=0xdfff;

/// Give the key a name outside UTF-8 is compared by, the name git on Windows writes in upper case, None for a name of UTF-8.
pub(crate) fn compared_on_windows(name: &SurrogateText) -> Option<String> {
    name.as_str().is_none().then_some(())?;
    let bytes = encoded(name)?;
    if std::str::from_utf8(&bytes).is_ok() {
        return None;
    }
    let mut written = String::from(OUTSIDE_UTF8);
    let mut rest = bytes.as_slice();
    while let Some(&lead) = rest.first() {
        let (code, length) = paired_at(rest);
        match code.map(|code| (code, char::from_u32(code))) {
            Some((_, Some(character))) => written.push(character),
            Some((code, None)) => written.push_str(&format!("{OUTSIDE_UTF8}{code:x}")),
            None => written.push_str(&format!("{lead:02x}")),
        }
        rest = &rest[length..];
    }
    Some(written.chars().map(upper_on_windows).collect())
}

/// Give the character git on Windows writes at the start of some bytes, an opening half and the closing half after it read as one.
fn paired_at(bytes: &[u8]) -> (Option<u32>, usize) {
    let (code, length) = character_at(bytes);
    let opening = code.filter(|code| OPENING_HALVES.contains(code) && bytes.len() > length);
    match opening.map(|opening| (opening, character_at(&bytes[length..]))) {
        Some((opening, (Some(closing), more))) if CLOSING_HALVES.contains(&closing) => {
            (Some(0x10000 + ((opening - OPENING_HALVES.start()) << 10) + (closing - CLOSING_HALVES.start())), length + more)
        }
        _ => (code, length),
    }
}

/// Give the character git on Windows reads at the start of some bytes and how many bytes it takes, None for a byte it writes as hex.
fn character_at(bytes: &[u8]) -> (Option<u32>, usize) {
    let follows = |count: usize| bytes.len() > count && bytes[1..=count].iter().all(|byte| byte & 0xc0 == 0x80);
    let tail = |count: usize| bytes[1..=count].iter().fold(0_u32, |code, byte| (code << 6) | u32::from(byte & 0x3f));
    let lead = bytes[0];
    match lead {
        0x00..=0x7f => (Some(u32::from(lead)), 1),
        0xc2..=0xdf if follows(1) => (Some((u32::from(lead & 0x1f) << 6) | tail(1)), 2),
        0xe0..=0xef if follows(2) && !(lead == 0xe0 && bytes[1] < 0xa0) => (Some((u32::from(lead & 0x0f) << 12) | tail(2)), 3),
        0xf0..=0xf4 if follows(3) && !(lead == 0xf0 && bytes[1] < 0x90) && !(lead == 0xf4 && bytes[1] >= 0x90) => (Some((u32::from(lead & 0x07) << 18) | tail(3)), 4),
        _ if lead >= FIRST_WRITTEN_AS_ITSELF => (Some(u32::from(lead)), 1),
        _ => (None, 1),
    }
}

/// Give the character a disk on Windows compares a character by, its one upper-case letter where it has one.
fn upper_on_windows(character: char) -> char {
    let mut upper = character.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(one), None) => one,
        _ => character,
    }
}
