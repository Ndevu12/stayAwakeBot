//! The carrying versions of a path a rewrite drops, and the removals an operator asked for.

use std::cell::RefCell;
use std::collections::BTreeSet;

use saw_git::merge::Unread;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Holders, PlanRepo, Removals, Scheduled, Stop, Survives, register_blob_removal, register_removal};
use crate::amend::history::{stored_entry, stored_text};
use crate::remediation::delivery::commits_carrying_within;

/// The paths dropped from every commit whose version carries a payload, and those commits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Purges {
    pub paths: BTreeSet<SurrogateText>,
    pub commits: BTreeSet<String>,
}

/// Collect the commits whose version of a path carries a payload, None when the history is too long to walk.
pub fn purge_carriers(repo: &PlanRepo<'_>, path: &SurrogateText, survives: Survives<'_>) -> Result<Option<BTreeSet<String>>, Unread> {
    Ok(commits_carrying_within(repo.objects, path, &|sha, at| survives(sha, at).is_some(), repo.most_path_commits)?.map(|found| found.into_iter().collect()))
}

/// Schedule a path to be dropped from every commit whose version of it carries a payload, recording those commits in `holders` when given.
pub fn register_purge(repo: &PlanRepo<'_>, path: &SurrogateText, purges: &mut Purges, survives: Survives<'_>, holders: Option<&mut Holders>) -> Result<Scheduled, Unread> {
    let Some(carriers) = purge_carriers(repo, path, survives)? else { return Ok(Scheduled::TooLarge) };
    if carriers.is_empty() {
        return Ok(Scheduled::Done);
    }
    purges.paths.insert(path.clone());
    purges.commits.extend(carriers.iter().cloned());
    if let Some(holders) = holders {
        holders.insert(path.clone(), carriers);
    }
    Ok(Scheduled::Done)
}

/// Schedule the removal an operator asked for of one file of a merge, and tell whether the merge's own version is scheduled.
pub fn register_merge_file_removal(repo: &PlanRepo<'_>, merge: &str, path: &SurrogateText, survives: Survives<'_>, purges: &mut Purges, taken: &mut Removals) -> Result<(Scheduled, bool), Stop> {
    let Some(entry) = stored_entry(repo.objects, merge, path)? else { return Ok((Scheduled::Done, false)) };
    let mut carriers = Holders::new();
    let outcome = register_purge(repo, path, purges, survives, Some(&mut carriers))?;
    if outcome != Scheduled::Done || carriers.get(path).is_some_and(|held| held.contains(merge)) {
        return Ok((outcome, outcome == Scheduled::Done));
    }
    let outcome = register_blob_removal(repo, path, &entry.oid, taken, &[merge.to_string()])?;
    let scheduled = outcome == Scheduled::Done && taken.blobs.get(path) == Some(&entry.oid) && taken.holders.get(path).is_some_and(|held| held.contains(merge));
    Ok((outcome, scheduled))
}

/// Schedule the removal an operator asked for: the version they were shown at `treeish`, and every other version that carries a payload.
pub fn register_operator_removal(repo: &PlanRepo<'_>, path: &SurrogateText, removals: &mut Removals, purges: &mut Purges, survives: Survives<'_>, treeish: &str, purge_holders: Option<&mut Holders>) -> Result<Scheduled, Stop> {
    let outcome = register_removal(repo, path, removals, treeish)?;
    if outcome != Scheduled::Done {
        return Ok(outcome);
    }
    Ok(register_purge(repo, path, purges, survives, purge_holders)?)
}

/// Collect the commits whose version of a path carries a footprint, None when the history is too long to walk.
pub fn carrying_commits(repo: &PlanRepo<'_>, path: &SurrogateText, carries: &dyn Fn(&str) -> bool) -> Result<Option<Vec<String>>, Unread> {
    let objects = repo.objects;
    let missed: RefCell<Option<Unread>> = RefCell::new(None);
    let found = commits_carrying_within(objects, path, &|sha, at| {
        if missed.borrow().is_some() {
            return false;
        }
        match stored_text(objects, sha, at) {
            Ok(text) => carries(&text),
            Err(unread) => {
                *missed.borrow_mut() = Some(unread);
                false
            }
        }
    }, repo.most_path_commits)?;
    match missed.into_inner() {
        Some(unread) => Err(unread),
        None => Ok(found),
    }
}
