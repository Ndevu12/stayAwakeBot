//! What `saw guard drift` found for one repository and what it did to the repository's tracking issue.

use crate::documents::guard_drift::DriftRecord;

/// The state of a repository's gate in the drift check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftState {
    Error,
    NoCi,
    NoGate,
    NotSawGuard,
    Behind,
    Unknown,
    Fresh,
    Floating,
}

impl DriftState {
    /// Name the state for the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            DriftState::Error => "error",
            DriftState::NoCi => "no-ci",
            DriftState::NoGate => "no-gate",
            DriftState::NotSawGuard => "not-saw-guard",
            DriftState::Behind => "behind",
            DriftState::Unknown => "unknown",
            DriftState::Fresh => "fresh",
            DriftState::Floating => "floating",
        }
    }

    /// Tell whether the repository is unprotected or out of date and needs a tracking issue.
    pub fn deficient(self) -> bool {
        matches!(self, DriftState::NoGate | DriftState::NoCi | DriftState::Behind)
    }

    /// Tell whether the repository is protected and current and its tracking issue closes.
    pub fn protected(self) -> bool {
        matches!(self, DriftState::Fresh | DriftState::Floating | DriftState::NotSawGuard)
    }
}

/// What was done to a repository's tracking issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueAction {
    None,
    Opened,
    Refreshed,
    Closed,
    Failed,
}

impl IssueAction {
    /// Name the action for the JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            IssueAction::None => "none",
            IssueAction::Opened => "opened",
            IssueAction::Refreshed => "refreshed",
            IssueAction::Closed => "closed",
            IssueAction::Failed => "failed",
        }
    }
}

/// One repository's drift check: the repository, its state, what was done to its issue, the
/// detail, and the issue's number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftOutcome {
    pub target: String,
    pub state: DriftState,
    pub action: IssueAction,
    pub detail: String,
    pub issue: Option<u64>,
}

impl DriftOutcome {
    /// An outcome that touched no issue.
    pub fn untouched(target: &str, state: DriftState, detail: &str) -> DriftOutcome {
        DriftOutcome { target: target.to_string(), state, action: IssueAction::None, detail: detail.to_string(), issue: None }
    }

    /// Describe the outcome for `saw guard drift --json`.
    pub fn record(&self) -> DriftRecord {
        DriftRecord {
            repository: self.target.clone(),
            state: self.state.as_str().to_string(),
            issue_action: self.action.as_str().to_string(),
            issue: self.issue,
            detail: self.detail.clone(),
        }
    }

    /// Tell whether the repository could not be checked or its issue could not be changed.
    pub fn incomplete(&self) -> bool {
        self.state == DriftState::Error || self.action == IssueAction::Failed
    }
}
