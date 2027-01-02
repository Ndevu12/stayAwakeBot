//! Tells a committed credential from an example value: a known example word, one repeated
//! character, or too little randomness.

const SEPARATORS: [char; 4] = [' ', '-', '_', '\n'];

/// Tells whether a matched value is a credential: no example marker in it, not one repeated
/// character, and at least the entropy the shape states.
pub fn is_credential(value: &str, example_markers: &[String], least_entropy: f64) -> bool {
    let lowered = value.to_ascii_lowercase();
    if example_markers.iter().any(|marker| holds_marker(value, &lowered, marker)) || is_one_character(value) {
        return false;
    }
    least_entropy <= 0.0 || entropy_bits(value) >= least_entropy
}

/// Tells whether a value holds an example marker: anywhere for a marker of one repeated character,
/// else as whole segments of the value, its lower-case copy telling where.
fn holds_marker(value: &str, lowered: &str, marker: &str) -> bool {
    let mut characters = marker.chars();
    let first = characters.next();
    if characters.all(|character| Some(character) == first) {
        return lowered.contains(marker);
    }
    (0..lowered.len())
        .filter(|&start| lowered.is_char_boundary(start) && lowered[start..].starts_with(marker))
        .any(|start| is_segment_edge(value, start) && is_segment_edge(value, start + marker.len()))
}

/// Tells whether a place in a value is a segment's edge: the value's edge, a character that is no
/// letter or digit, a change between letter and digit, or the start of a capitalised word.
fn is_segment_edge(value: &str, at: usize) -> bool {
    let (Some(before), Some(after)) = (value[..at].chars().next_back(), value[at..].chars().next()) else { return true };
    let next_is_lower = value[at..].chars().nth(1).is_some_and(char::is_lowercase);
    !before.is_alphanumeric() || !after.is_alphanumeric() || before.is_alphabetic() != after.is_alphabetic()
        || (before.is_lowercase() && after.is_uppercase())
        || (before.is_uppercase() && after.is_uppercase() && next_is_lower)
}

/// Tells whether a value is one character repeated, its separators aside.
fn is_one_character(value: &str) -> bool {
    let mut characters = value.chars().filter(|character| !SEPARATORS.contains(character) && *character != '\r');
    let Some(first) = characters.next() else { return true };
    characters.all(|character| character == first)
}

/// Gives the Shannon entropy of a value, in bits per character.
pub fn entropy_bits(value: &str) -> f64 {
    let mut counts: Vec<(char, usize)> = Vec::new();
    for character in value.chars() {
        match counts.iter_mut().find(|(seen, _)| *seen == character) {
            Some((_, count)) => *count += 1,
            None => counts.push((character, 1)),
        }
    }
    let total = value.chars().count() as f64;
    counts.iter().map(|(_, count)| *count as f64 / total).map(|share| -share * share.log2()).sum()
}
