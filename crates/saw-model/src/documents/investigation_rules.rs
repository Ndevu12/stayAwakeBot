//! The rules every reader of an investigation shares: what kind of ref a ref is, which pushes brought
//! a payload, which repositories were read in full, and which indicators only give context.

use super::investigation::{IndicatorKind, Investigation, PushEvent, RefState, RepositoryInvestigation, RepositoryState};

/// What a ref is to the clean-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Branch,
    Tag,
    PullRequest,
    /// A commit GitHub still serves after a push overwrote it, pinned at collection.
    Overwritten,
    /// A name the copy held outside `refs/`, such as `HEAD`.
    OutsideRefs,
    Other,
}

impl RefState {
    /// Give what kind of ref this is.
    pub fn kind(&self) -> RefKind {
        ref_kind(&self.reference)
    }

    /// Give the ref's short name: a branch or tag without its folder, an overwritten commit's id.
    pub fn short_name(&self) -> &str {
        ["refs/heads/", "refs/tags/", "refs/recovered/", OUTSIDE_REFS].iter().find_map(|folder| self.reference.strip_prefix(folder)).unwrap_or(&self.reference)
    }
}

/// The ref folder an evidence copy keeps the names its bundle held outside `refs/` in.
pub const OUTSIDE_REFS: &str = "refs/saw-outside/";

/// Give what kind of ref a ref name is.
pub fn ref_kind(reference: &str) -> RefKind {
    if reference.starts_with("refs/heads/") {
        RefKind::Branch
    } else if reference.starts_with("refs/tags/") {
        RefKind::Tag
    } else if reference.starts_with("refs/pull/") {
        RefKind::PullRequest
    } else if reference.starts_with("refs/recovered/") {
        RefKind::Overwritten
    } else if reference.starts_with(OUTSIDE_REFS) {
        RefKind::OutsideRefs
    } else {
        RefKind::Other
    }
}

impl PushEvent {
    /// Whether this push or force-push brought a new payload, which the pushing machine holds.
    pub fn pushed_a_payload(&self) -> bool {
        self.new_payload && matches!(self.kind.as_str(), "push" | "force_push")
    }
}

impl RepositoryInvestigation {
    /// Tell whether the repository was read in full: checked, no part of its copy or stored versions
    /// unread, and every logged commit fetched.
    pub fn read_in_full(&self) -> bool {
        self.state != RepositoryState::NotChecked && self.partly_read.is_none() && self.unread_versions == 0 && self.unretrievable.is_empty()
    }
}

impl Investigation {
    /// Give every account that pushed a payload, sorted, each once.
    pub fn payload_pushers(&self) -> Vec<String> {
        let mut actors: Vec<String> = self.repositories.iter().flat_map(|repository| &repository.events).filter(|event| event.pushed_a_payload()).filter_map(|event| event.actor.clone()).collect();
        actors.sort();
        actors.dedup();
        actors
    }
}

impl IndicatorKind {
    /// Whether a value of this kind only gives context and never marks compromise alone: a file name.
    pub fn context_only(self) -> bool {
        matches!(self, IndicatorKind::FileName)
    }
}
