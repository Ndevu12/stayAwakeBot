//! Tells what a hook event brought into the working tree, and whether HEAD holds it.

use std::collections::BTreeSet;

use saw_git::repository_queries::{RepositoryQueries, is_fresh_from_a_clone};
use saw_git::working_tree::{commit_at, paths_between};
use saw_model::object_id::full_object_id;

/// Tell whether a checkout names no commit before it, the zeros git writes for a clone, in an id of any length.
pub fn names_no_commit(before: &str) -> bool {
    !before.is_empty() && before.bytes().all(|digit| digit == b'0')
}

/// Where git names the commit a merge, a pull or a rebase moved HEAD from.
const ORIG_HEAD: &str = "ORIG_HEAD";

/// Tell whether HEAD holds what a hook event brought, false for a file checkout and a squash merge.
pub fn head_holds_what_arrived(event: &str, args: &[String]) -> bool {
    match event {
        "post-checkout" => args.get(2).map(String::as_str) == Some("1"),
        "post-merge" => args.first().map(String::as_str) != Some("1"),
        _ => true,
    }
}

/// List the paths git wrote or removed when an event moved HEAD to the commit `head`, None for a clone
/// and when git could not say. `given` is the text git gave the hook.
pub fn files_git_wrote(queries: &RepositoryQueries<'_>, event: &str, args: &[String], given: &str, head: &str) -> Option<BTreeSet<Vec<u8>>> {
    let mut moves = match event {
        "post-checkout" => vec![(args.first().and_then(|before| full_object_id(before)).filter(|before| !names_no_commit(before))?, head.to_string())],
        "post-rewrite" => rewritten_commits(given),
        _ => Vec::new(),
    };
    if event != "post-checkout" {
        moves.extend(commit_at(queries, ORIG_HEAD).map(|before| (before, head.to_string())));
    }
    if moves.is_empty() {
        return None;
    }
    let mut written = BTreeSet::new();
    for (before, after) in moves.iter().filter(|(before, after)| before != after) {
        written.extend(paths_between(queries, before, after)?);
    }
    Some(written)
}

/// Tell whether an event is the first checkout after a clone, whose earlier reading may not have covered the folder.
pub fn is_the_first_checkout(queries: &RepositoryQueries<'_>, event: &str) -> bool {
    event == "post-checkout" && is_fresh_from_a_clone(queries)
}

/// Read each commit git rewrote with the one it became, a line that names no two commits left out.
fn rewritten_commits(given: &str) -> Vec<(String, String)> {
    let pair = |line: &str| {
        let mut words = line.split_whitespace();
        Some((full_object_id(words.next()?)?, full_object_id(words.next()?)?))
    };
    given.lines().filter_map(pair).collect()
}
