//! Python's case rules: sre's for patterns that ignore case (lowering a character, telling whether
//! it has case, and listing the other characters that match it), and how `str` lowers, capitalises
//! and folds text.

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

/// Lower text as `str.lower` lowers it: each character by its full lowercase mapping, and a capital
/// sigma that ends a word as a final sigma. Takes the text. Returns it lowered.
pub fn lowercase_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut lowered = String::with_capacity(text.len());
    for at in 0..chars.len() {
        push_lowered(&chars, at, &mut lowered);
    }
    lowered
}

/// Capitalise text as `str.capitalize` does: the first character by its full title-case mapping,
/// every other character lowered as `str.lower` lowers it, the whole text read for a final sigma.
/// Takes the text. Returns it capitalised.
pub fn capitalize(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut capitalised = String::with_capacity(text.len());
    let Some(first) = chars.first() else {
        return capitalised;
    };
    let titles = &tables().titles_unlike_capitals;
    match titles.binary_search_by_key(first, |(key, _)| *key) {
        Ok(index) => capitalised.extend(titles[index].1.iter()),
        Err(_) => capitalised.push_str(&upper(&first.to_string())),
    }
    for at in 1..chars.len() {
        push_lowered(&chars, at, &mut capitalised);
    }
    capitalised
}

/// Write one character of a text lowered as `str.lower` lowers it. Takes the text's characters, the
/// character's index and the text being written.
fn push_lowered(chars: &[char], at: usize, lowered: &mut String) {
    let ch = chars[at];
    if ch == CAPITAL_SIGMA {
        lowered.push(if ends_a_word(chars, at) { FINAL_SIGMA } else { SMALL_SIGMA });
        return;
    }
    let full_lowerings = &tables().full_lowerings;
    match full_lowerings.binary_search_by_key(&ch, |(key, _)| *key) {
        Ok(index) => lowered.extend(full_lowerings[index].1.iter()),
        Err(_) => lowered.push(lowercase(ch)),
    }
}

const CAPITAL_SIGMA: char = '\u{3a3}';
const SMALL_SIGMA: char = '\u{3c3}';
const FINAL_SIGMA: char = '\u{3c2}';

/// Tell whether a capital sigma ends a word: a cased character comes before it and none after it,
/// case-ignorable characters skipped. Takes the text's characters and the sigma's index. Returns the
/// answer.
fn ends_a_word(chars: &[char], at: usize) -> bool {
    let tables = tables();
    let kept = |ch: &&char| !tables.case_ignorable.holds(u32::from(**ch));
    let cased = |ch: &char| tables.final_sigma_cased.holds(u32::from(*ch));
    chars[..at].iter().rev().find(kept).is_some_and(cased) && !chars[at + 1..].iter().find(kept).is_some_and(cased)
}

/// Write text in capitals as `str.upper` does. Takes the text. Returns it in capitals.
pub fn upper(text: &str) -> String {
    let uppercases = &tables().uppercases;
    let mut capitals = String::with_capacity(text.len());
    for ch in text.chars() {
        match uppercases.binary_search_by_key(&ch, |(key, _)| *key) {
            Ok(index) => capitals.extend(uppercases[index].1.iter()),
            Err(_) => capitals.push(ch),
        }
    }
    capitals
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
