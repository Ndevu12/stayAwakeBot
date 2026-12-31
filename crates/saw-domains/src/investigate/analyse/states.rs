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

/// Give the state a repository is in from its carrying branches, tags and other refs and its stored
/// blobs, never clean or to review while it stores a carried blob.
pub fn repository_state(states: &[RefState], stored: &StoredBlobs) -> RepositoryState {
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
