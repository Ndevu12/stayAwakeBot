//! Reads what commits hold and change: parents, diffs, merges and merge bases.

use std::collections::BTreeSet;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_utils::program_text::split_lines;

use crate::calls::{DIFF_LINES_AT, DIFF_NAMES, LOG_MERGES, MERGE_BASE, REV_LIST_ANY_COMMIT, REV_LIST_COUNT_ALL, REV_LIST_PARENTS};
use crate::history::GitRepo;

/// Read the parents a commit stores. Takes the repository and the commit. Returns them, or None.
pub fn parents(repo: &GitRepo<'_>, commit: &str) -> Option<Vec<String>> {
    let listed = repo.answer(REV_LIST_PARENTS.with(&[commit])).unwrap_or_default();
    let words: Vec<String> = listed.split(is_space).filter(|word| !word.is_empty()).map(String::from).collect();
    (!words.is_empty()).then(|| words[1..].to_vec())
}

/// List the paths that differ between two commits or trees. Takes the repository, the base, the
/// target and the diff filter letters. Returns the paths, or None.
pub fn changed_paths(repo: &GitRepo<'_>, base: &str, target: &str, diff_filter: &str) -> Option<BTreeSet<SurrogateText>> {
    let listed = repo.listing(DIFF_NAMES.with(&[diff_filter, base, target]), Vec::new())?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(decoded).collect())
}

/// Read the lines the diff from a base to a target adds to a path, without their `+` and without
/// the `+++` header. Takes the repository, the base, the target and the path. Returns them joined
/// by newlines, or None.
pub fn added_text(repo: &GitRepo<'_>, base: &str, target: &str, path: &SurrogateText) -> Option<String> {
    let diff = repo.answer_at(DIFF_LINES_AT.with(&[base, target]), vec![encoded(path)?])?;
    let added: Vec<&str> = split_lines(&diff).into_iter().filter(|line| !line.starts_with("+++")).filter_map(|line| line.strip_prefix('+')).collect();
    Some(added.join("\n"))
}

/// List the merges whose first-parent diff is not empty, on every branch, tag and fetched branch.
/// Takes the repository. Returns their ids, newest first, or None.
pub fn merge_commits(repo: &GitRepo<'_>) -> Option<Vec<String>> {
    let log = repo.answer(LOG_MERGES.call())?;
    let mut candidates = Vec::new();
    let mut current: Option<String> = None;
    let mut changed = false;
    for line in split_lines(&log) {
        if let Some(id) = line.strip_prefix('\x01') {
            if let Some(merge) = current.take().filter(|merge| !merge.is_empty() && changed) {
                candidates.push(merge);
            }
            current = Some(id.trim_matches(is_space).to_string());
            changed = false;
        } else if !line.trim_matches(is_space).is_empty() {
            changed = true;
        }
    }
    if let Some(merge) = current.filter(|merge| !merge.is_empty() && changed) {
        candidates.push(merge);
    }
    Some(candidates)
}

/// Find the merge base of several commits. Takes the repository and the commits. Returns the first
/// base git names, or an empty text.
pub fn merge_base(repo: &GitRepo<'_>, commits: &[String]) -> String {
    let commits: Vec<&str> = commits.iter().map(String::as_str).collect();
    let named = repo.answer(MERGE_BASE.with(&commits)).unwrap_or_default();
    named.trim_matches(is_space).split('\n').next().unwrap_or_default().to_string()
}

/// Tell whether a repository holds any commit. Takes the repository. Returns the answer, or None
/// when git could not answer.
pub fn holds_a_commit(repo: &GitRepo<'_>) -> Option<bool> {
    repo.answer(REV_LIST_ANY_COMMIT.call()).map(|listed| !listed.trim_matches(is_space).is_empty())
}

/// Count the commits every reference of a repository reaches, zero when git gives no count.
pub fn commits_every_reference_reaches(repo: &GitRepo<'_>) -> u64 {
    let counted = repo.trimmed(REV_LIST_COUNT_ALL.call());
    if counted.is_empty() || !counted.chars().all(|ch| ch.is_ascii_digit()) {
        return 0;
    }
    counted.parse().unwrap_or(0)
}
