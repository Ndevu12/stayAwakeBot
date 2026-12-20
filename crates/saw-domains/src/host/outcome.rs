//! What one host check established, including whether it was in a position to establish anything:
//! a check that found nothing and a check that could not look are different answers.

use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use super::models::{HygieneIssue, BLOCKED_ID, BLOCKED_SURFACE_ID};
use saw_utils::patterns::PatternError;

/// The state a check ended in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    CheckedClean,
    Found,
    Unknown,
    Blocked,
    NotImplemented,
}

impl CheckState {
    /// Name the state as main does. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            CheckState::CheckedClean => "checked-clean",
            CheckState::Found => "found",
            CheckState::Unknown => "unknown",
            CheckState::Blocked => "blocked",
            CheckState::NotImplemented => "not-implemented",
        }
    }
}

/// One check's findings and the state it was in when it produced them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub label: String,
    pub state: CheckState,
    pub issues: Vec<HygieneIssue>,
    pub reason: Option<String>,
}

impl CheckOutcome {
    /// Tell whether the check was in a position to establish its answer. Returns the answer.
    pub fn established(&self) -> bool {
        self.state != CheckState::Blocked
    }
}

/// What stopped a check: the kind of failure and its message, as main names an exception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckStopped {
    pub kind: String,
    pub message: String,
}

/// Build the finding a blocked check contributes. Takes the check's label, what stopped it, and
/// whether it certifies the start-up surface, which makes the hole hold rotation back. Returns it.
pub fn blocked_issue(label: &str, reason: impl Into<SurrogateText>, certifies_surface: bool) -> HygieneIssue {
    let mut detail = SurrogateTextBuilder::default();
    detail.push_view(reason.into().view());
    detail.push_str(" This run did not cover that surface.");
    HygieneIssue::new(
        if certifies_surface { BLOCKED_SURFACE_ID } else { BLOCKED_ID },
        "unknown",
        format!("This host did not let the {label} check finish"),
        detail.finish(),
        "Resolve what stopped it and re-run, or inspect that surface yourself.",
    )
}

/// Run one check and say what state it ended in. Takes its label, the check, an optional question
/// asked first that names what keeps the check from seeing everything, and whether it certifies the
/// start-up surface. Returns the outcome.
pub fn run_probe(
    label: &str,
    check: impl FnOnce() -> Result<Vec<HygieneIssue>, CheckStopped>,
    predicate: Option<&dyn Fn() -> Result<Option<String>, CheckStopped>>,
    certifies_surface: bool,
) -> CheckOutcome {
    let reason = match predicate.map(|ask| ask()) {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(reason))) => Some(reason),
        Some(Err(stopped)) => Some(format!("{} while preparing it.", stopped.kind)),
    }
    .filter(|reason| !reason.is_empty());
    let outcome = |state, issues, reason| CheckOutcome { label: label.to_string(), state, issues, reason };
    let mut issues = match check() {
        Ok(issues) => issues,
        Err(stopped) => {
            let stopped = format!("{}: {}.", stopped.kind, stopped.message);
            return outcome(CheckState::Blocked, vec![blocked_issue(label, &stopped, certifies_surface)], Some(stopped));
        }
    };
    if let Some(reason) = reason {
        issues.push(blocked_issue(label, &reason, certifies_surface));
        return outcome(CheckState::Blocked, issues, Some(reason));
    }
    if issues.iter().any(|issue| issue.severity == "unknown") {
        return outcome(CheckState::Unknown, issues, None);
    }
    if issues.is_empty() {
        return outcome(CheckState::CheckedClean, issues, None);
    }
    outcome(CheckState::Found, issues, None)
}

/// Name a check stopped by a pattern that failed to compile or search.
pub fn pattern_stopped(error: PatternError) -> CheckStopped {
    CheckStopped { kind: "PatternError".to_string(), message: error.to_string() }
}
