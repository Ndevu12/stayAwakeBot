//! Finds the character a Unicode name or alias names, as Python's `unicode_escape` codec reads
//! `\N{…}`: stored names and aliases, Hangul syllables and prefix-derived names, with ASCII letters
//! matched without regard to case and named sequences left out.

mod data;
mod derived;

/// Find the character a name, alias or derived name names. Takes the name. Returns the character, or
/// None.
pub fn named(name: &str) -> Option<char> {
    let folded = name.to_ascii_uppercase();
    let names = data::names();
    names.exact.get(folded.as_str()).copied()
        .or_else(|| derived::hangul_syllable(&folded, &names.hangul))
        .or_else(|| derived::prefixed(&folded, &names.rules))
}
