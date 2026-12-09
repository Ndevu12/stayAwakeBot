//! Python's `re` case rules for patterns that ignore case: lowering a character, telling whether
//! it has case, and listing the other characters that match it.

use super::table::tables;

/// Lower a character as sre lowers it, by its simple lowercase mapping. Takes the character.
/// Returns the lowered character.
pub fn lowercase(ch: char) -> char {
    if ch.is_ascii() {
        return ch.to_ascii_lowercase();
    }
    tables().lowered(u32::from(ch)).and_then(char::from_u32).unwrap_or(ch)
}

/// Tell whether a character has case, as sre's `unicode_iscased` answers. Takes the character.
/// Returns the answer.
pub fn is_cased(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic();
    }
    tables().cased.holds(u32::from(ch))
}

/// List the other characters that match a lowered character when sre ignores case, from
/// `re._casefix`. Takes the lowered character. Returns them, empty when there are none.
pub fn other_cases(lowered: char) -> &'static [char] {
    let other_cases = &tables().other_cases;
    other_cases.binary_search_by_key(&lowered, |(key, _)| *key).map_or(&[], |index| other_cases[index].1.as_slice())
}

/// Lower a character as sre lowers it for an ASCII-only pattern. Takes the character. Returns the
/// lowered character.
pub fn ascii_lowercase(ch: char) -> char {
    ch.to_ascii_lowercase()
}

/// Tell whether a character has case for an ASCII-only pattern. Takes the character. Returns the
/// answer.
pub fn is_ascii_cased(ch: char) -> bool {
    ch.is_ascii_alphabetic()
}

/// Fold the case of text as `str.casefold` does. Takes the text. Returns it folded.
pub fn casefold(text: &str) -> String {
    let casefolds = &tables().casefolds;
    let mut folded = String::with_capacity(text.len());
    for ch in text.chars() {
        match casefolds.binary_search_by_key(&ch, |(key, _)| *key) {
            Ok(index) => folded.extend(casefolds[index].1.iter()),
            Err(_) => folded.push(ch),
        }
    }
    folded
}
