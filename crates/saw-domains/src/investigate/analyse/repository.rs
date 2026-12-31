//! Investigates one repository from its git facts, the engine's judgement of its stored blobs and its
//! push log, in the rules' order.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{RepositoryInvestigation, StoredPayload};

use super::carrying::carrying_commits;
use super::events::{Carried, classified};
use super::git_facts::{GitFacts, TipBlobs};
use super::push_log::LoggedPush;
use super::states::{BRANCHES, ref_states, repository_state};
use super::stored::StoredBlobs;

/// What one repository's investigation gives besides its document part.
pub struct Investigated {
    pub repository: RepositoryInvestigation,
    /// The sha256 of each carried blob's file.
    pub sha256_of: BTreeMap<String, String>,
    /// The branches whose tip holds a workflow weakness.
    pub weak_workflows: Vec<String>,
}

/// What names one repository and what was collected about it.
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
    let state = repository_state(&refs, stored);
    let events = classified(collected.log, &Carried { facts, carrying: &carrying, confirmed: &stored.confirmed, tips: &tips, any: !carried.is_empty() });
    let mut sha256_of = BTreeMap::new();
    let mut payload_blobs = Vec::new();
    for (blob, judged) in &stored.carried {
        let file = facts.blob_file(blob);
        if let Some(file) = &file {
            sha256_of.insert(blob.clone(), file.sha256.clone());
        }
        payload_blobs.push(StoredPayload {
            blob: blob.clone(),
            signature_ids: stored.signature_ids(blob),
            confirmed: stored.confirmed.contains(blob),
            paths: judged.paths.iter().cloned().collect(),
            bytes: file.map_or(0, |file| file.bytes),
        });
    }
    let push_log_from = collected.log.iter().map(|push| push.timestamp.clone()).min();
    let repository = RepositoryInvestigation {
        account: collected.account.to_string(),
        name: collected.name.to_string(),
        state,
        payload_blobs,
        carrying_commits: carrying.into_values().collect(),
        refs,
        events,
        unretrievable: collected.unretrievable,
        push_log_from,
    };
    Investigated { repository, sha256_of, weak_workflows: weak_workflows(facts, &stored.weaknesses) }
}

/// Name each branch whose tip holds a blob a workflow weakness names.
fn weak_workflows(facts: &dyn GitFacts, weaknesses: &BTreeSet<String>) -> Vec<String> {
    if weaknesses.is_empty() {
        return Vec::new();
    }
    let tips = TipBlobs::new(facts, weaknesses);
    facts.refs().into_iter().filter(|(reference, commit)| reference.starts_with(BRANCHES) && !tips.of(commit).is_empty()).map(|(reference, _)| reference).collect()
}
