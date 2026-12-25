//! Whether one merge alone brought a file into a repository's history.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{entries_at, parents};
use saw_git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::brought::born_at_merge;
use super::ordered::short;
use super::path_history::MAX_PATH_HISTORY;

/// Name the merge that brought a version of a file: None when any other commit brought or changed a file at the path, links aside,
/// when a merged branch held a file of that name in any folder and letter case, or when the version is at another path too.
pub fn merge_that_alone_brought(repo: &GitRepo<'_>, path: &SurrogateText, oid: &str) -> Result<Option<String>, Unread> {
    let Some(mut versions) = repo.path_versions(std::slice::from_ref(path), MAX_PATH_HISTORY).map_err(Unread)? else { return Ok(None) };
    let versions = versions.remove(path).unwrap_or_default();
    let Some(writers) = versions.get(oid) else { return Ok(None) };
    for (_, others) in versions.iter().filter(|(other, _)| *other != oid) {
        if !stored_as_links(repo, path, others)? {
            return Ok(None);
        }
    }
    let Some(merge) = only_commit_to_add(repo, path, writers)? else { return Ok(None) };
    let before = parents(repo, &merge).ok_or_else(|| Unread(format!("the parents of {}", short(&merge))))?;
    if before.len() != 2 {
        return Ok(None);
    }
    let name = path.view().after_last('/').casefold();
    for parent in &before {
        let held = entries_at(repo, parent, None).ok_or_else(|| Unread(format!("the files of {}", short(parent))))?;
        if held.iter().any(|(other, entry)| entry.oid == oid || other.view().after_last('/').casefold() == name) {
            return Ok(None);
        }
    }
    Ok(repo.blob_paths(oid)?.is_some_and(|paths| paths.iter().all(|other| other == path)).then_some(merge))
}

/// Tell whether every commit that wrote a path stored a link there.
fn stored_as_links(repo: &GitRepo<'_>, path: &SurrogateText, writers: &[String]) -> Result<bool, Unread> {
    for commit in writers {
        let entry = repo.entry_at(commit, path).ok_or_else(|| Unread(format!("the files of {}", short(commit))))?;
        if entry.is_none_or(|entry| entry.mode != SYMLINK_MODE) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Find the one merge among the commits that put a file at a path. None when another commit put one there, in place of a link too, or when a parent held the path.
fn only_commit_to_add(repo: &GitRepo<'_>, path: &SurrogateText, writers: &[String]) -> Result<Option<String>, Unread> {
    let mut added = None;
    for commit in writers {
        if !follows_a_file(repo, path, commit)? && added.replace(commit.clone()).is_some() {
            return Ok(None);
        }
    }
    let Some(commit) = added else { return Ok(None) };
    let born = born_at_merge(repo, &commit, &BTreeSet::from([path.clone()]))?;
    Ok((!born.is_empty()).then_some(commit))
}

/// Tell whether a parent of a commit holds a file at a path. A link or a submodule is none.
fn follows_a_file(repo: &GitRepo<'_>, path: &SurrogateText, commit: &str) -> Result<bool, Unread> {
    for parent in parents(repo, commit).ok_or_else(|| Unread(format!("the parents of {}", short(commit))))? {
        let entry = repo.entry_at(&parent, path).ok_or_else(|| Unread(format!("the files of {}", short(&parent))))?;
        if entry.is_some_and(|entry| ![SYMLINK_MODE, GITLINK_MODE].contains(&entry.mode.as_str())) {
            return Ok(true);
        }
    }
    Ok(false)
}
