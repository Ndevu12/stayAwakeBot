//! Which files a merge added itself, told apart from those git's own merge of its parents puts there.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{entries_at, parents};
use saw_git::history::reads::HistoryReads;
use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::brought::born_at_merge;
use super::ordered::short;

/// Find which of the paths a merge of two parents added itself: no parent holds the path or its content under another name, and git's own merge of them does not hold it.
pub fn added_by_the_merge(history: &dyn HistoryReads, repo: &GitRepo<'_>, merge: &str, paths: &BTreeSet<SurrogateText>) -> Result<BTreeSet<SurrogateText>, Unread> {
    let files_of = |commit: &str| Unread(format!("the files of {}", short(commit)));
    let before = parents(repo, merge).ok_or_else(|| Unread(format!("the parents of {}", short(merge))))?;
    let ([first, second], false) = (before.as_slice(), paths.is_empty()) else { return Ok(BTreeSet::new()) };
    let born: Vec<SurrogateText> = born_at_merge(repo, merge, paths)?.into_iter().collect();
    if born.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut added = entries_at(repo, merge, Some(&born)).ok_or_else(|| files_of(merge))?;
    for parent in &before {
        let held: BTreeSet<String> = entries_at(repo, parent, None).ok_or_else(|| files_of(parent))?.into_iter().map(|(_, entry)| entry.oid).collect();
        added.retain(|(_, entry)| !held.contains(&entry.oid));
    }
    if added.is_empty() {
        return Ok(BTreeSet::new());
    }
    let Ok(replay) = history.replay() else { return Ok(BTreeSet::new()) };
    let Some(merged) = replay.merge_tree(first, second) else { return Ok(BTreeSet::new()) };
    let left_out_by_git = |path: &SurrogateText| !merged.conflicted.contains_key(path) && replay.objects().entry_at(&merged.tree, path) == Some(None);
    Ok(added.into_iter().map(|(path, _)| path).filter(left_out_by_git).collect())
}
