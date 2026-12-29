//! Writes a stored name the way git on Windows writes it on a disk.

use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The lowest byte outside UTF-8 that git on Windows writes in the character of its number, each lower one in two hex digits.
const FIRST_WRITTEN_AS_ITSELF: u8 = 0xa0;

/// Marks a half of a pair that git on Windows writes alone, a character no stored name holds.
const LONE_HALF: char = '\0';

/// Write a stored name the way git on Windows writes it on a disk, each byte outside UTF-8 a character of its own or two hex digits.
pub(crate) fn written_on_windows(name: &SurrogateText) -> String {
    if let Some(text) = name.as_str() {
        return text.to_string();
    }
    let Some(bytes) = encoded(name) else { return name.with_surrogates_replaced() };
    let mut written = String::new();
    let mut rest = bytes.as_slice();
    while let Some(&lead) = rest.first() {
        let (code, length) = character_at(rest);
        match code {
            Some(code) => match char::from_u32(code) {
                Some(character) => written.push(character),
                None => written.push_str(&format!("{LONE_HALF}{code:x}")),
            },
            None => written.push_str(&format!("{lead:02x}")),
        }
        rest = &rest[length..];
    }
    written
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
