//! Whether one merge alone brought a file into a repository's history.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{entries_at, parents};
use saw_git::history::reads::{ObjectReads, SYMLINK_MODE};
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

/// Find the one commit among those that wrote a path none of whose parents holds it, None when there are more.
fn only_commit_to_add(repo: &GitRepo<'_>, path: &SurrogateText, writers: &[String]) -> Result<Option<String>, Unread> {
    let asked = BTreeSet::from([path.clone()]);
    let mut added = None;
    for commit in writers {
        if !born_at_merge(repo, commit, &asked)?.is_empty() && added.replace(commit.clone()).is_some() {
            return Ok(None);
        }
    }
    Ok(added)
}
