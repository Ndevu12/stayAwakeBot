//! Investigates one repository from its git facts, the engine's judgement of its stored blobs and its
//! push log, in the rules' order.

use std::collections::{BTreeMap, BTreeSet};

use saw_engine::scan::JudgedBlob;
use saw_model::documents::investigation::{CarryingCommit, PushEvent, RefState, RepositoryInvestigation, StoredPayload};

use super::carrying::carrying_commits;
use super::events::{Carried, OVERWRITTEN_UNKNOWN, PUSHED_UNKNOWN, classified};
use super::git_facts::{GitFacts, TipBlobs};
use super::push_log::LoggedPush;
use super::states::{BRANCHES, Missing, ref_states, repository_state};
use super::stored::{StoredBlobs, signature_ids};

/// What one repository's investigation gives besides its document part.
pub struct Investigated {
    pub repository: RepositoryInvestigation,
    /// The sha256 of each carried blob's file.
    pub sha256_of: BTreeMap<String, String>,
    /// The branches whose tip holds a workflow that runs outsiders' code with the repository's secrets.
    pub weak_workflows: Vec<String>,
}

/// What names one repository and what was collected about it.
#[derive(Clone)]
pub struct Collected<'a> {
    pub account: &'a str,
    pub name: &'a str,
    pub log: &'a [LoggedPush],
    pub unretrievable: Vec<String>,
}

/// Investigate one repository.
pub fn investigated(collected: Collected<'_>, facts: &dyn GitFacts, stored: &StoredBlobs) -> Investigated {
    let carried = stored.carried_ids();
    let commit = |id: &str| facts.commit(id);
    let carrying = if carried.is_empty() { BTreeMap::new() } else { carrying_commits(&facts.written_against_parents(), &carried, &commit) };
    let tips = TipBlobs::new(facts, &carried);
    let refs = if carried.is_empty() { Vec::new() } else { ref_states(facts, &carrying.keys().cloned().collect(), &tips) };
    let (events, unknown_arrivals) = classified(collected.log, &Carried { facts, carrying: &carrying, payloads: &stored.payloads, tips: &tips, places: &refs, any: !carried.is_empty() });
    let (state, incomplete) = repository_state(&refs, stored, &Missing { unretrievable: &collected.unretrievable, from_the_copy: missing_from_the_copy(&events, &collected.unretrievable) });
    let unreachable_blobs = unreachable(&carried, &refs, carrying.values());
    let mut sha256_of = BTreeMap::new();
    let mut described = |blob: &String, judged: &JudgedBlob| {
        let file = facts.blob_file(blob);
        let bytes = file.as_ref().map_or(0, |file| file.bytes);
        if let Some(file) = file {
            sha256_of.insert(blob.clone(), file.sha256);
        }
        StoredPayload { blob: blob.clone(), signature_ids: signature_ids(judged), confirmed: stored.confirmed.contains(blob), paths: judged.paths.iter().cloned().collect(), bytes }
    };
    let payload_blobs: Vec<StoredPayload> = stored.carried.iter().map(|(blob, judged)| described(blob, judged)).collect();
    let review_blobs: Vec<StoredPayload> = stored.review.iter().map(|(blob, judged)| described(blob, judged)).collect();
    sha256_of.retain(|blob, _| stored.carried.contains_key(blob));
    let push_log_from = collected.log.iter().map(|push| push.timestamp.clone()).min();
    let repository = RepositoryInvestigation {
        account: collected.account.to_string(),
        name: collected.name.to_string(),
        state,
        payload_blobs,
        review_blobs,
        carrying_commits: carrying.into_values().collect(),
        refs,
        events,
        unretrievable: collected.unretrievable,
        unreachable_blobs,
        unknown_arrivals,
        unread_versions: stored.unread_versions,
        not_checked: incomplete,
        partly_read: None,
        push_log_from,
    };
    Investigated { repository, sha256_of, weak_workflows: outsiders_workflows(facts, &stored.outsiders_workflows) }
}

/// Give the logged commits the copy does not hold, besides those GitHub no longer serves.
fn missing_from_the_copy(events: &[PushEvent], unretrievable: &[String]) -> usize {
    let missing: BTreeSet<&String> = events
        .iter()
        .filter_map(|event| match event.unknown.as_deref() {
            Some(OVERWRITTEN_UNKNOWN) => Some(&event.before),
            Some(PUSHED_UNKNOWN) => Some(&event.after),
            _ => None,
        })
        .filter(|commit| !unretrievable.contains(commit))
        .collect();
    missing.len()
}

/// Give the carried blobs no ref's tip holds and no carrying commit brought.
fn unreachable<'a>(carried: &BTreeSet<String>, refs: &[RefState], carrying: impl Iterator<Item = &'a CarryingCommit>) -> Vec<String> {
    let mut left = carried.clone();
    for blob in refs.iter().flat_map(|state| &state.tip_blobs).chain(carrying.flat_map(|commit| &commit.blobs)) {
        left.remove(blob);
    }
    left.into_iter().collect()
}

/// Name each branch whose tip holds a workflow that runs outsiders' code with the repository's secrets.
fn outsiders_workflows(facts: &dyn GitFacts, workflows: &BTreeSet<String>) -> Vec<String> {
    if workflows.is_empty() {
        return Vec::new();
    }
    let tips = TipBlobs::new(facts, workflows);
    facts.refs().into_iter().filter(|(reference, commit)| reference.starts_with(BRANCHES) && !tips.of(commit).is_empty()).map(|(reference, _)| reference).collect()
}
