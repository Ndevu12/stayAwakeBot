//! Tells a committed credential from an example value: a known example word, one repeated
//! character, or too little randomness.

const SEPARATORS: [char; 4] = [' ', '-', '_', '\n'];

/// Tells whether a matched value is a credential: no example marker in it, not one repeated
/// character, and at least the entropy the shape states.
pub fn is_credential(value: &str, example_markers: &[String], least_entropy: f64) -> bool {
    let lowered = value.to_lowercase();
    if example_markers.iter().any(|marker| lowered.contains(marker.as_str())) || is_one_character(value) {
        return false;
    }
    least_entropy <= 0.0 || entropy_bits(value) >= least_entropy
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
