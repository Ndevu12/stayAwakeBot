//! Lists the calls a conflict resolution wrote to names neither side of the merge has in the file.

use std::collections::BTreeSet;

/// How the reason of a conflicted path whose resolution calls names neither side has starts.
pub const UNSEEN_CALLS_REASON_PREFIX: &str = "conflict resolution calls names neither side has:";

/// The most unseen calls a reason lists.
const MOST_CALLS_LISTED: usize = 5;

/// Tell whether a character belongs in a name: an ASCII letter or digit, `_` or `$`.
fn in_name(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

/// Split text into its names with where each ends: runs of name characters that do not start with a digit.
fn names_in(text: &str) -> impl Iterator<Item = (&str, usize)> {
    text.char_indices()
        .filter(move |(at, ch)| in_name(*ch) && !text[..*at].ends_with(in_name))
        .map(move |(start, _)| {
            let end = text[start..].find(|ch: char| !in_name(ch)).map_or(text.len(), |length| start + length);
            (&text[start..end], end)
        })
        .filter(|(name, _)| !name.starts_with(|first: char| first.is_ascii_digit()))
}

/// List the names the written text calls, followed by `(` past spaces or tabs, that no side's text holds.
pub fn calls_neither_side_has(written: &str, sides: &[&str]) -> Vec<String> {
    let known: BTreeSet<&str> = sides.iter().flat_map(|side| names_in(side).map(|(name, _)| name)).collect();
    let mut unseen: Vec<String> = Vec::new();
    for (name, end) in names_in(written) {
        let called = written[end..].trim_start_matches([' ', '\t']).starts_with('(');
        if called && !known.contains(name) && !unseen.iter().any(|listed| listed == name) {
            unseen.push(name.to_string());
        }
    }
    unseen
}

/// Word the reason for calls a resolution brought in, listing the first few.
pub fn unseen_calls_reason(unseen: &[String]) -> String {
    let listed: Vec<&str> = unseen.iter().take(MOST_CALLS_LISTED).map(String::as_str).collect();
    let more = unseen.len().saturating_sub(MOST_CALLS_LISTED);
    let tail = if more > 0 { format!(" and {more} more") } else { String::new() };
    format!("{UNSEEN_CALLS_REASON_PREFIX} {}{tail}", listed.join(", "))
}
