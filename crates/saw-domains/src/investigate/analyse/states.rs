//! Gives the refs whose tip or history carries a worm's blob, and the state a repository is in now.

use std::collections::BTreeSet;

use saw_model::documents::investigation::{RefState, RepositoryState};
use saw_model::documents::investigation_rules::RefKind;

use super::git_facts::{GitFacts, TipBlobs};
use super::stored::StoredBlobs;

/// The ref folder of a repository's branches.
pub const BRANCHES: &str = "refs/heads/";

/// The ref folder of a repository's pull requests.
pub const PULL_REQUESTS: &str = "refs/pull/";

/// Give each ref whose tip holds a carried blob or whose history holds a carrying commit.
pub fn ref_states(facts: &dyn GitFacts, carrying: &BTreeSet<String>, tips: &TipBlobs<'_>) -> Vec<RefState> {
    let commits: Vec<String> = carrying.iter().cloned().collect();
    let reaching = if commits.is_empty() { BTreeSet::new() } else { facts.refs_containing(&commits) };
    let mut states = Vec::new();
    for (reference, commit) in facts.refs() {
        let tip = tips.of(&commit);
        let history_carries = reaching.contains(&reference);
        if !tip.is_empty() || history_carries {
            states.push(RefState { reference, commit, tip_blobs: tip.into_iter().collect(), history_carries });
        }
    }
    states
}

/// The logged commits a repository's reading could not hold.
pub struct Missing<'a> {
    /// The commits GitHub no longer serves.
    pub unretrievable: &'a [String],
    /// The count of other logged commits its copy does not hold.
    pub from_the_copy: usize,
}

/// Give the state a repository is in from its carrying refs, its stored blobs and the logged commits it
/// could not hold, with why it could not be checked when only review or nothing is proven.
pub fn repository_state(states: &[RefState], stored: &StoredBlobs, missing: &Missing<'_>) -> (RepositoryState, Option<String>) {
    let proven = proven_state(states, stored);
    let gaps = reading_gaps(stored, missing);
    if proven_harm(proven) || gaps.is_empty() {
        return (proven, None);
    }
    let review = if proven == RepositoryState::Review { format!("; {} stored files need review", stored.review.len()) } else { String::new() };
    (RepositoryState::NotChecked, Some(format!("its reading is incomplete: {}{review}", gaps.join("; "))))
}

/// Give each part of a repository's reading left out: stored versions not read and logged commits it
/// could not hold.
pub fn reading_gaps(stored: &StoredBlobs, missing: &Missing<'_>) -> Vec<String> {
    let mut gaps = Vec::new();
    if stored.unread_versions > 0 {
        gaps.push(unread_versions_gap(stored.unread_versions));
    }
    if !missing.unretrievable.is_empty() {
        gaps.push(format!("{} commits the push log names could not be fetched from GitHub", missing.unretrievable.len()));
    }
    if missing.from_the_copy > 0 {
        gaps.push(format!("{} commits the push log names are missing from its copy", missing.from_the_copy));
    }
    gaps
}

/// Give the part of a reading that stored versions the engine could not read leave out.
pub fn unread_versions_gap(count: u64) -> String {
    format!("{count} stored versions could not be read")
}

/// Tell whether a state proves infected content, which an incomplete reading never hides.
pub fn proven_harm(state: RepositoryState) -> bool {
    matches!(state, RepositoryState::InfectedNow | RepositoryState::TracesAtTip | RepositoryState::CompromisedHistory | RepositoryState::ResidueOnly)
}

/// Give the worst state the carrying refs and stored blobs prove, never clean or to review while it
/// stores a carried blob.
fn proven_state(states: &[RefState], stored: &StoredBlobs) -> RepositoryState {
    let branches: Vec<&RefState> = states.iter().filter(|state| matches!(state.kind(), RefKind::Branch | RefKind::Tag)).collect();
    let at_tip: BTreeSet<&String> = branches.iter().flat_map(|state| &state.tip_blobs).collect();
    if at_tip.iter().any(|blob| stored.payloads.contains(*blob)) {
        RepositoryState::InfectedNow
    } else if !at_tip.is_empty() {
        RepositoryState::TracesAtTip
    } else if !branches.is_empty() {
        RepositoryState::CompromisedHistory
    } else if !states.is_empty() || !stored.carried.is_empty() {
        RepositoryState::ResidueOnly
    } else if !stored.review.is_empty() {
        RepositoryState::Review
    } else {
        RepositoryState::Clean
    }
}

/// Give a state's place in the order repositories are listed, the worst first.
pub fn state_rank(state: RepositoryState) -> u8 {
    match state {
        RepositoryState::InfectedNow => 0,
        RepositoryState::TracesAtTip | RepositoryState::CompromisedHistory => 1,
        RepositoryState::ResidueOnly => 2,
        RepositoryState::Review => 3,
        RepositoryState::NotChecked => 4,
        RepositoryState::Clean => 5,
    }
}
