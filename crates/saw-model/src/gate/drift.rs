//! What `saw guard drift` found for one repository and what it did to the repository's tracking issue.

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;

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

/// An issue's number as GitHub gave it, whatever its type: its JSON, and its text in the report,
/// none for a number that counts as false.
#[derive(Debug, Clone, PartialEq)]
pub struct IssueNumber {
    pub json: Document,
    pub shown: Option<String>,
}

impl IssueNumber {
    /// Hold the number an answer gave.
    pub fn of(number: &Value) -> IssueNumber {
        let json = serde_json::to_value(number).ok().and_then(|json| serde_json::from_value(json).ok()).unwrap_or(Document::Null);
        IssueNumber { json, shown: number.is_truthy().then(|| number.display_text()) }
    }
}

/// One repository's drift check and what was done to its issue.
#[derive(Debug, Clone, PartialEq)]
pub struct DriftOutcome {
    pub target: String,
    pub state: DriftState,
    pub action: IssueAction,
    pub detail: String,
    pub issue: Option<IssueNumber>,
    /// Why a pin was not compared with its latest release, none when each was.
    pub not_compared: Option<String>,
    /// What could not be read beside a gate that was graded, and why.
    pub unread: Option<String>,
}

impl DriftOutcome {
    /// An outcome that touched no issue.
    pub fn untouched(target: &str, state: DriftState, detail: &str) -> DriftOutcome {
        DriftOutcome { target: target.to_string(), state, action: IssueAction::None, detail: detail.to_string(), issue: None, not_compared: None, unread: None }
    }

    /// Describe the outcome for `saw guard drift --json`.
    pub fn record(&self) -> DriftRecord {
        DriftRecord {
            repository: self.target.clone(),
            state: self.state.as_str().to_string(),
            issue_action: self.action.as_str().to_string(),
            issue: self.issue.as_ref().map(|issue| issue.json.clone()),
            detail: [Some(self.detail.clone()), self.unread.clone()].into_iter().flatten().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" "),
        }
    }

    /// Tell whether the repository needs an issue and names no GitHub repository to file it in.
    pub fn has_nowhere_to_file(&self) -> bool {
        self.state.deficient() && self.action == IssueAction::None
    }

    /// Tell whether the issue the repository needs changed was not.
    pub fn issue_left_undone(&self) -> bool {
        self.action == IssueAction::Failed || self.has_nowhere_to_file()
    }

    /// Tell whether the repository could not be checked in full or its issue could not be changed.
    pub fn incomplete(&self) -> bool {
        matches!(self.state, DriftState::Error | DriftState::Unknown) || self.not_compared.is_some() || self.unread.is_some() || self.issue_left_undone()
    }
}
