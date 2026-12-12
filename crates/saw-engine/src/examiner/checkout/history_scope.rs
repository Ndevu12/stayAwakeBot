//! Says what a scan of the files checked out leaves to a scan of the repository's history.

use saw_git::history_tips::{commit_count, refs_under};
use saw_git::repository_queries::RepositoryQueries;

pub const CHECKED_OUT_ONLY: &str = "This covers the files checked out now,";

/// Say what a scan of the files checked out now leaves to `saw scan --history`. Takes the
/// repository's queries. Returns the note, None for a repository storing nothing more or one git
/// cannot count.
pub(super) fn note(queries: &RepositoryQueries<'_>) -> Option<String> {
    let count = commit_count(queries);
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
