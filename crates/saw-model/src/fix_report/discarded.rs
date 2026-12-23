//! What a discard did: each repository's line, and whether everything asked of the run was done.

use super::kept_branch::{KeptBranch, KeptFor};

/// Tell whether each fix branch was deleted or found to hold the operator's own commits.
pub fn every_branch_settled(failed: &[String], kept: &[KeptBranch]) -> bool {
    failed.is_empty() && kept.iter().all(|branch| matches!(branch.kept_for, KeptFor::OwnCommits { .. }))
}

/// What became of one step of a discard, or of one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardOutcome {
    pub line: String,
    pub complete: bool,
}

/// Each repository's outcome, and whether the run did everything it was asked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discarded {
    pub outcomes: Vec<DiscardOutcome>,
    pub complete: bool,
}

impl Discarded {
    /// A run that acted on nothing, and whether that is all it was asked for.
    pub fn nothing(complete: bool) -> Discarded {
        Discarded { outcomes: Vec::new(), complete }
    }

    /// Count the repositories where something asked for was not done.
    pub fn unfinished(&self) -> usize {
        self.outcomes.iter().filter(|outcome| !outcome.complete).count()
    }
}

impl DiscardOutcome {
    /// A step that did what it was asked.
    pub fn done(line: String) -> DiscardOutcome {
        DiscardOutcome { line, complete: true }
    }

    /// A step that did not.
    pub fn unfinished(line: String) -> DiscardOutcome {
        DiscardOutcome { line, complete: false }
    }

    /// Join the steps of one repository into its outcome.
    pub fn joined(steps: &[DiscardOutcome]) -> DiscardOutcome {
        let line = steps.iter().map(|step| step.line.as_str()).collect::<Vec<_>>().join("  \u{b7}  ");
        DiscardOutcome { line, complete: steps.iter().all(|step| step.complete) }
    }
}
