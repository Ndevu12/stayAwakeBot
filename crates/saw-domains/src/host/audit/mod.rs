//! What `saw audit` runs: every host check in order, each run to the state it ended in.

mod advisory_stores;
mod content_judges;
mod on_this_host;
pub mod report;
mod session;

use super::models::{persistence_surface_is_enumerable, HygieneIssue, UNANSWERED_WARNING_IDS};
use super::models::ids::is_rotation_unsafe;
use super::outcome::{run_probe, CheckOutcome, CheckState, CheckStopped};

pub use content_judges::{ContentJudgesHere, GlobalTree};
pub use on_this_host::{BranchToCheck, HostAudit};
pub use session::AuditSession;

/// One check's work: its findings, or what stopped it.
pub type CheckWork<'a> = Box<dyn FnOnce() -> Result<Vec<HygieneIssue>, CheckStopped> + 'a>;

/// The question asked before a check, naming what keeps it from seeing everything.
pub type CheckPrecondition<'a> = Box<dyn Fn() -> Result<Option<String>, CheckStopped> + 'a>;

/// One check of the audit: its label, its work and the question asked before it.
pub struct AuditCheck<'a> {
    pub label: &'static str,
    pub work: CheckWork<'a>,
    pub precondition: Option<CheckPrecondition<'a>>,
}

/// The checks that read the start-up surface only on Linux and macOS.
const POSIX_ONLY: [&str; 5] = ["self-hosted runner", "OS-service persistence", "SSH authorized_keys", "shell startup files", "running processes"];

/// The checks whose gap leaves the start-up surface certified all the same.
const NOT_THE_SURFACE: [&str; 3] = ["cached credentials", "branch protection", "global install tree"];

/// Run one check of the audit to the state it ended in: not implemented, never clean, for a check
/// with no reading on this system.
pub fn run_check(check: AuditCheck<'_>) -> CheckOutcome {
    let AuditCheck { label, work, precondition } = check;
    if POSIX_ONLY.contains(&label) && !persistence_surface_is_enumerable() {
        return CheckOutcome { label: label.to_string(), state: CheckState::NotImplemented, issues: Vec::new(), reason: None };
    }
    run_probe(label, work, precondition.as_deref(), !NOT_THE_SURFACE.contains(&label))
}

/// How an audit ended, for its exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEnding {
    /// Something found makes rotating a credential unsafe, or was not verified.
    RotationUnsafe,
    /// A check could not answer.
    Incomplete,
    /// A warning, or a check for one that gave no answer, and the run asked to fail on one.
    IssuesFound,
    /// Nothing the run gates on.
    Passed,
}

/// Tell how an audit ended from its outcomes and whether the run fails on a warning.
pub fn audit_ending(outcomes: &[CheckOutcome], fail_on_issues: bool) -> AuditEnding {
    let issues: Vec<&HygieneIssue> = outcomes.iter().flat_map(|outcome| &outcome.issues).collect();
    if issues.iter().any(|issue| is_rotation_unsafe(&issue.id)) {
        return AuditEnding::RotationUnsafe;
    }
    if outcomes.iter().any(|outcome| outcome.state == CheckState::Blocked) {
        return AuditEnding::Incomplete;
    }
    let gating = issues.iter().any(|issue| issue.severity == "warning" || UNANSWERED_WARNING_IDS.contains(&issue.id.as_str()));
    if fail_on_issues && gating { AuditEnding::IssuesFound } else { AuditEnding::Passed }
}
