//! Finds the characters whose names Unicode derives by rule: the Hangul syllables, built from the
//! names of their parts, and the ideographs and other characters named by a prefix and their code
//! point in hex.

use super::data::{Hangul, Rule};

/// The prefix of every Hangul syllable name.
const HANGUL_PREFIX: &str = "HANGUL SYLLABLE ";

/// Find the longest part a spelling starts with, the first of equal length winning. Takes the
/// spelling and the parts. Returns the part's index and length, or None.
fn longest_part(spelling: &str, parts: &[&str]) -> Option<(usize, usize)> {
    let mut found: Option<(usize, usize)> = None;
    for (index, part) in parts.iter().enumerate() {
        if spelling.starts_with(part) && found.is_none_or(|(_, length)| part.len() > length) {
            found = Some((index, part.len()));
        }
    }
    found
}

/// Find the Hangul syllable an upper-case name names, reading its lead, vowel and tail parts each as
/// the longest part that fits. Takes the name and the Hangul parts. Returns the syllable, or None.
pub(super) fn hangul_syllable(name: &str, hangul: &Hangul) -> Option<char> {
    let mut spelling = name.strip_prefix(HANGUL_PREFIX)?;
    let mut indexes = [0usize; 3];
    for (slot, parts) in [&hangul.lead, &hangul.vowel, &hangul.tail].into_iter().enumerate() {
        let (index, length) = longest_part(spelling, parts)?;
        indexes[slot] = index;
        spelling = &spelling[length..];
    }
    if !spelling.is_empty() {
        return None;
    }
    let [lead, vowel, tail] = indexes;
    let offset = (lead * hangul.vowel.len() + vowel) * hangul.tail.len() + tail;
    char::from_u32(hangul.first + u32::try_from(offset).ok()?)
}

/// Read the hex digits of a derived name, written as `%04X` writes them. Takes the upper-case digits.
/// Returns the value, or None for any other form.
fn written_hex(digits: &str) -> Option<u32> {
    let canonical = digits.len() == 4 || (5..=6).contains(&digits.len()) && !digits.starts_with('0');
    let all_hex = digits.bytes().all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte));
    (canonical && all_hex).then(|| u32::from_str_radix(digits, 16).ok()).flatten()
}

/// Find the character an upper-case name derives by a prefix and a hex code point. Takes the name
/// and the rules. Returns the character, or None.
pub(super) fn prefixed(name: &str, rules: &[Rule]) -> Option<char> {
    rules.iter().find_map(|rule| {
        let code = written_hex(name.strip_prefix(rule.prefix)?)?;
        (rule.first..=rule.last).contains(&code).then(|| char::from_u32(code)).flatten()
    })
}
