//! Reads what commits hold and change: parents, diffs, merges and merge bases.

use std::collections::BTreeSet;

use saw_utils::characters::is_space;

use saw_utils::program_text::split_lines;

use crate::history::GitRepo;

/// Read the parents a commit stores. Takes the repository and the commit. Returns them, or None.
pub fn parents(repo: &GitRepo<'_>, commit: &str) -> Option<Vec<String>> {
    let listed = repo.answer(&["rev-list", "--parents", "-n", "1", commit]).unwrap_or_default();
    let words: Vec<String> = listed.split(is_space).filter(|word| !word.is_empty()).map(String::from).collect();
    (!words.is_empty()).then(|| words[1..].to_vec())
}

/// List the paths that differ between two commits or trees. Takes the repository, the base, the
/// target and the diff filter letters. Returns the paths, or None.
pub fn changed_paths(repo: &GitRepo<'_>, base: &str, target: &str, diff_filter: &str) -> Option<BTreeSet<String>> {
    let filter = format!("--diff-filter={diff_filter}");
    let listed = repo.answer(&["diff", "--name-only", "-z", &filter, base, target])?;
    Some(listed.split('\0').filter(|path| !path.is_empty()).map(String::from).collect())
}

/// Read the lines the diff from a base to a target adds to a path, without their `+` and without
/// the `+++` header. Takes the repository, the base, the target and the path. Returns them joined
/// by newlines, or None.
pub fn added_text(repo: &GitRepo<'_>, base: &str, target: &str, path: &str) -> Option<String> {
    let diff = repo.answer(&["diff", "--unified=0", "--no-color", base, target, "--", path])?;
    let added: Vec<&str> = split_lines(&diff).into_iter().filter(|line| !line.starts_with("+++")).filter_map(|line| line.strip_prefix('+')).collect();
    Some(added.join("\n"))
}

/// List the merges whose first-parent diff is not empty, on every branch, tag and fetched branch.
/// Takes the repository. Returns their ids, newest first, or None.
pub fn merge_commits(repo: &GitRepo<'_>) -> Option<Vec<String>> {
    let log = repo.answer(&["log", "--merges", "--branches", "--tags", "--remotes", "--diff-merges=first-parent", "--name-only", "--format=%x01%H"])?;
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
    let mut args = vec!["merge-base", "--octopus"];
    args.extend(commits.iter().map(String::as_str));
    let named = repo.answer(&args).unwrap_or_default();
    named.trim_matches(is_space).split('\n').next().unwrap_or_default().to_string()
}

/// Tell whether a repository holds any commit. Takes the repository. Returns the answer, or None
/// when git could not answer.
pub fn holds_a_commit(repo: &GitRepo<'_>) -> Option<bool> {
    repo.answer(&["rev-list", "--max-count=1", "--all"]).map(|listed| !listed.trim_matches(is_space).is_empty())
}

/// Count the commits every reference of a repository reaches, zero when git gives no count.
pub fn commits_every_reference_reaches(repo: &GitRepo<'_>) -> u64 {
    let counted = repo.trimmed(&["rev-list", "--count", "--all"]);
    if counted.is_empty() || !counted.chars().all(|ch| ch.is_ascii_digit()) {
        return 0;
    }
    counted.parse().unwrap_or(0)
}
