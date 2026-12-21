//! The clean versions a rewrite puts back: an earlier clean version, or content the operator supplied.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::reads::{Entry, ObjectReads};
use saw_git::merge::Unread;
use saw_git::working_tree::saved_branch::store_blob;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Holders, PlanRepo, Scheduled, Survives, foreign_history, short};
use crate::amend::history::stored_entry;
use crate::remediation::delivery::MAX_PATH_HISTORY;
use crate::remediation::oracle::ContentJudge;

/// The versions put back: each path's carrying blob with the entry that replaces it, and the commits that hold it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Substitutes {
    pub by_path: BTreeMap<SurrogateText, (String, Entry)>,
    pub commits: BTreeSet<String>,
}

/// The closest earlier clean version of a file: its entry and the commit it came from, short and in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanAncestor {
    pub entry: Entry,
    pub short: String,
    pub commit: String,
}

/// Search a path's first-parent history, newest first, for the closest version that differs from HEAD and carries no payload.
pub fn clean_ancestor(objects: &GitRepo<'_>, path: &SurrogateText, survives: Survives<'_>) -> Result<Option<CleanAncestor>, Unread> {
    let head = stored_entry(objects, "HEAD", path)?.map(|entry| entry.oid);
    let changed = objects
        .first_parent_commits_of(path, MAX_PATH_HISTORY)
        .ok_or_else(|| Unread(format!("every copy of {}", path.with_surrogates_replaced())))?;
    if changed.len() >= MAX_PATH_HISTORY {
        return Ok(None);
    }
    for sha in changed {
        let Some(Some(entry)) = objects.entry_at(&sha, path) else { continue };
        if Some(&entry.oid) == head.as_ref() {
            continue;
        }
        if survives(&sha, path).is_none() {
            return Ok(Some(CleanAncestor { entry, short: short(&sha).to_string(), commit: sha }));
        }
    }
    Ok(None)
}

/// Schedule an entry to be put back wherever history holds a path at the blob it has at `treeish`, recording those commits in `holders` when given.
pub fn register_substitute(objects: &GitRepo<'_>, path: &SurrogateText, entry: Entry, substitutes: &mut Substitutes, treeish: &str, holders: Option<&mut Holders>) -> Result<Scheduled, Unread> {
    let Some(current) = stored_entry(objects, treeish, path)? else { return Ok(Scheduled::Done) };
    let Some((_holders, foreign)) = foreign_history(objects, path, &current.oid)? else { return Ok(Scheduled::TooLarge) };
    if foreign.is_empty() {
        return Ok(Scheduled::Done);
    }
    substitutes.by_path.insert(path.clone(), (current.oid, entry));
    substitutes.commits.extend(foreign.iter().cloned());
    if let Some(holders) = holders {
        holders.insert(path.clone(), foreign.into_iter().collect());
    }
    Ok(Scheduled::Done)
}

/// Scan content the operator supplied and, when it carries no payload, schedule it to replace a path wherever history holds the blob the path has at HEAD.
pub fn register_supply(repo: &PlanRepo<'_>, path: &SurrogateText, content: &[u8], substitutes: &mut Substitutes, judge: &dyn ContentJudge, holders: Option<&mut Holders>) -> Result<Scheduled, Unread> {
    if judge.confirms(content, &path.with_surrogates_replaced(), false).is_some() {
        return Ok(Scheduled::Carries);
    }
    let Some(current) = stored_entry(repo.objects, "HEAD", path)? else { return Ok(Scheduled::Done) };
    let Some(blob) = store_blob(repo.git, repo.repo, content.to_vec()) else { return Ok(Scheduled::Unwritable) };
    register_substitute(repo.objects, path, Entry { mode: current.mode, oid: blob }, substitutes, "HEAD", holders)
}
