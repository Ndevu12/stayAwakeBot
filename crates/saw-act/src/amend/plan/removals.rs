//! The whole-file versions a rewrite takes out, and which of them the delivered branches dropped.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::deliveries::{Walk, is_ancestor};
use saw_git::history_tips::branches::branches_carrying;
use saw_git::merge::Unread;
use saw_git::write::replacement::Replacement;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Holders, PlanRepo, Scheduled, Stop};
use crate::amend::history::stored_entry;
use crate::remediation::delivery::history_within;

/// The whole-file versions to take out: each path's blob, the commits that hold it, and those commits by path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removals {
    pub blobs: BTreeMap<SurrogateText, String>,
    pub commits: BTreeSet<String>,
    pub holders: Holders,
}

/// Name the paths the delivered branches dropped: each delivered replacement's removed paths, and every
/// removal whose holding commits a delivered branch reaches.
pub fn delivered_removals(replacements: &BTreeMap<String, Replacement>, delivered_reach: &BTreeSet<String>, remove_holders: &Holders, purge_holders: Option<&Holders>) -> BTreeSet<SurrogateText> {
    let mut held = remove_holders.clone();
    for (path, holders) in purge_holders.into_iter().flatten() {
        held.entry(path.clone()).or_default().extend(holders.iter().cloned());
    }
    let mut out: BTreeSet<SurrogateText> = held.into_iter().filter(|(_, holders)| holders.iter().any(|sha| delivered_reach.contains(sha))).map(|(path, _)| path).collect();
    for (sha, replacement) in replacements {
        if delivered_reach.contains(sha) {
            out.extend(replacement.removed.iter().cloned());
        }
    }
    out
}

/// Schedule a path to be dropped wherever history holds the blob it has at `treeish`.
pub fn register_removal(repo: &PlanRepo<'_>, path: &SurrogateText, removals: &mut Removals, treeish: &str) -> Result<Scheduled, Stop> {
    let Some(entry) = stored_entry(repo.objects, treeish, path)? else { return Ok(Scheduled::Done) };
    register_blob_removal(repo, path, &entry.oid, removals, &[])
}

/// Schedule a path to be dropped wherever history holds it at one blob, only from the commit that
/// delivered it and the commits after it when its ids are given.
pub fn register_blob_removal(repo: &PlanRepo<'_>, path: &SurrogateText, oid: &str, removals: &mut Removals, delivered_in: &[String]) -> Result<Scheduled, Stop> {
    let Some((_holders, mut foreign)) = foreign_history(repo, path, oid)? else { return Ok(Scheduled::TooLarge) };
    if !delivered_in.is_empty() {
        foreign = after_delivery(repo, path, foreign, delivered_in)?;
    }
    if foreign.is_empty() {
        return Ok(Scheduled::Done);
    }
    removals.blobs.insert(path.clone(), oid.to_string());
    removals.commits.extend(foreign.iter().cloned());
    removals.holders.insert(path.clone(), foreign.into_iter().collect());
    Ok(Scheduled::Done)
}

/// Keep the holders that are a delivery commit or come after one, or report the delivery gone from history.
pub fn after_delivery(repo: &PlanRepo<'_>, path: &SurrogateText, holders: Vec<String>, delivered_in: &[String]) -> Result<Vec<String>, Stop> {
    let unsure = || Stop::Unread(Unread(format!("which copies of {} came with the malware", path.with_surrogates_replaced())));
    let mut after = Vec::new();
    for sha in holders {
        let answers: Vec<Option<bool>> = delivered_in.iter().map(|commit| is_ancestor(repo.objects, commit, &sha)).collect();
        if answers.contains(&Some(true)) {
            after.push(sha);
        } else if answers.contains(&None) {
            return Err(unsure());
        }
    }
    if after.is_empty() {
        let present: Vec<Option<Vec<(String, String, String)>>> = delivered_in.iter().map(|commit| branches_carrying(repo.view, commit)).collect();
        if present.iter().any(Option::is_none) {
            return Err(unsure());
        }
        if !present.iter().flatten().any(|found| !found.is_empty()) {
            return Err(Stop::DeliveryGone(path.clone()));
        }
    }
    Ok(after)
}

/// Walk a path's history on every branch into the commits that hold it and those holding exactly
/// one blob, None when the history is too long to walk.
pub fn foreign_history(repo: &PlanRepo<'_>, path: &SurrogateText, oid: &str) -> Result<Option<(Vec<String>, Vec<String>)>, Unread> {
    let objects = repo.objects;
    let Some(changed) = history_within(objects, path, Walk::EveryBranch, repo.most_path_commits)? else { return Ok(None) };
    let (mut holders, mut foreign) = (Vec::new(), Vec::new());
    for sha in changed {
        let Some(entry) = stored_entry(objects, &sha, path)? else { continue };
        if entry.oid == oid {
            foreign.push(sha.clone());
        }
        holders.push(sha);
    }
    Ok(Some((holders, foreign)))
}
