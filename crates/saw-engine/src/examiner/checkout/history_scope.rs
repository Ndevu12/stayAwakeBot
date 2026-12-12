//! Says what a scan of the files checked out leaves to a scan of the repository's history.

use saw_utils::characters::is_space;

use super::queries::Queries;

pub const CHECKED_OUT_ONLY: &str = "This covers the files checked out now,";

/// Say what a scan of the files checked out now leaves to `saw scan --history`. Takes the
/// repository's queries. Returns the note, None for a repository storing nothing more or one git
/// cannot count.
pub(super) fn note(queries: &Queries<'_>) -> Option<String> {
    let count = queries.text(&["rev-list", "--count", "HEAD"]);
    let count = count.trim();
    let commits: i64 = if !count.is_empty() && count.bytes().all(|byte| byte.is_ascii_digit()) { count.parse().ok()? } else { return None };
    let (branches, tags) = (refs_under(queries, "refs/heads"), refs_under(queries, "refs/tags"));
    let (earlier, others) = (commits - 1, (branches - 1).max(0));
    let mut parts = Vec::new();
    if earlier != 0 {
        parts.push(format!("{earlier} earlier {}", if earlier == 1 { "commit" } else { "commits" }));
    }
    if others != 0 {
        parts.push(format!("{others} other {}", if others == 1 { "branch" } else { "branches" }));
    }
    if tags != 0 {
        parts.push(format!("{tags} {}", if tags == 1 { "tag" } else { "tags" }));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("{CHECKED_OUT_ONLY} not the {}. Run `saw scan --history` to check those too.", parts.join(", ")))
}

/// Count the references under a prefix. Takes the queries and the prefix. Returns the count, zero
/// when they cannot be listed.
fn refs_under(queries: &Queries<'_>, prefix: &str) -> i64 {
    let listed = queries.text(&["for-each-ref", "--format=%(refname)", prefix]);
    listed.split(ends_a_line).filter(|line| !line.chars().all(is_space)).count() as i64
}

/// Tell whether a character ends a line, as `str.splitlines` splits. Takes the character. Returns
/// the answer.
fn ends_a_line(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}')
}
