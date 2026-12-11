//! How the analysis builds its patterns and measures its text: patterns compiled once, call names
//! written as an alternation, and distances counted in characters, as main counts them.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

/// A pattern compiled the first time it is used.
pub(crate) type Compiled = LazyLock<Result<Pattern, PatternError>>;

/// Give a pattern compiled once. Takes it. Returns the pattern, or why it does not compile.
pub(crate) fn compiled(pattern: &Compiled) -> Result<&Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Write call names as one group of alternatives, longest first so a longer name wins over its
/// prefix, the dotted parts of each joined by optional white space. Takes the names. Returns the
/// group.
pub(crate) fn name_alternation(names: &[&str]) -> String {
    alternation(names, |name| name.split('.').map(escape).collect::<Vec<_>>().join(r"\s*\.\s*"))
}

/// Write names as one group of alternatives, longest first, each escaped as it is written. Takes
/// the names. Returns the group.
pub(crate) fn literal_alternation(names: &[&str]) -> String {
    alternation(names, escape)
}

fn alternation(names: &[&str], written: impl Fn(&str) -> String) -> String {
    let mut longest_first = names.to_vec();
    longest_first.sort_by_key(|name| std::cmp::Reverse(name.chars().count()));
    format!("(?:{})", longest_first.into_iter().map(written).collect::<Vec<_>>().join("|"))
}

/// Find where a run of characters ends. Takes the text, the byte position the run starts at and
/// how many characters it holds at most. Returns the byte position after it.
pub(crate) fn after_chars(text: &str, from: usize, count: usize) -> usize {
    text[from..].char_indices().nth(count).map_or(text.len(), |(at, _)| from + at)
}

/// Find where a run of characters before a position starts. Takes the text, the byte position the
/// run ends at and how many characters it holds at most. Returns the byte position it starts at.
pub(crate) fn before_chars(text: &str, to: usize, count: usize) -> usize {
    if count == 0 {
        return to;
    }
    text[..to].char_indices().rev().nth(count - 1).map_or(0, |(at, _)| at)
}

/// Count the characters of a text, past a limit only as far as needed. Takes the text and the
/// limit. Returns whether it holds more characters than the limit.
pub(crate) fn longer_than(text: &str, limit: usize) -> bool {
    text.len() > limit && text.chars().count() > limit
}

/// Find the same place in a view of the text that keeps each character's position. Takes the view
/// the position is in, the byte position and the other view. Returns the byte position in the
/// other view.
pub(crate) fn same_place(from_view: &str, at: usize, other_view: &str) -> usize {
    if from_view.len() == other_view.len() && from_view.is_ascii() && other_view.is_ascii() {
        return at;
    }
    after_chars(other_view, 0, from_view[..at].chars().count())
}
