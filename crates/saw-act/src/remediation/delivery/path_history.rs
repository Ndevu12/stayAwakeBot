//! The commits that changed a path, and whether a version came from a delivery.

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{Walk, is_ancestor, path_commits};
use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The most commits of one path's history that are walked.
pub const MAX_PATH_HISTORY: usize = 100_000;

/// List the commits that changed a path, newest first, or None when the history is too long to walk.
pub fn history_of(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    walk: Walk<'_>,
) -> Result<Option<Vec<String>>, Unread> {
    history_within(repo, path, walk, MAX_PATH_HISTORY)
}

/// List the commits that changed a path, newest first, or None when the history reaches `most_commits`.
pub fn history_within(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    walk: Walk<'_>,
    most_commits: usize,
) -> Result<Option<Vec<String>>, Unread> {
    let changed = path_commits(repo, path, walk)
        .ok_or_else(|| Unread(format!("every copy of {}", path.with_surrogates_replaced())))?;
    Ok((changed.len() < most_commits).then_some(changed))
}

/// Tell whether the version of a file a commit holds was set by one of a delivery's ids or a later commit, None when git could not tell.
pub fn came_after(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    forms: &[String],
    start: &str,
) -> Option<bool> {
    let walk = if start.is_empty() {
        Walk::FromHead
    } else {
        Walk::From(start)
    };
    let changed = history_of(repo, path, walk).ok()??;
    let latest = changed.first()?;
    let answers: Vec<Option<bool>> = forms
        .iter()
        .map(|form| {
            if form == latest {
                Some(true)
            } else {
                is_ancestor(repo, form, latest)
            }
        })
        .collect();
    if answers.contains(&Some(true)) {
        return Some(true);
    }
    if answers.contains(&None) {
        None
    } else {
        Some(false)
    }
}

/// Collect the commits on every branch whose version of a path carries a payload, newest first, or None when the history is too long to walk.
pub fn commits_carrying(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    carries: &dyn Fn(&str, &SurrogateText) -> bool,
) -> Result<Option<Vec<String>>, Unread> {
    commits_carrying_within(repo, path, carries, MAX_PATH_HISTORY)
}

/// Collect the commits on every branch whose version of a path carries a payload, None when the history reaches `most_commits`.
pub fn commits_carrying_within(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    carries: &dyn Fn(&str, &SurrogateText) -> bool,
    most_commits: usize,
) -> Result<Option<Vec<String>>, Unread> {
    let Some(changed) = history_within(repo, path, Walk::EveryBranch, most_commits)? else {
        return Ok(None);
    };
    Ok(Some(
        changed
            .into_iter()
            .filter(|commit| carries(commit, path))
            .collect(),
    ))
}
