//! The remediations a finding can get: a trusted recovery, a computed fix offered for review, or a
//! deferral to a person with the reason and the action to take.

use std::fmt;
use std::io;

use saw_detect::obfuscation::AnalysisError;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Why the finding was deferred: no repository, not tracked, born infected, a plain literal, legitimate edits, or unread history.
pub const NO_VCS: &str = "no-vcs";
pub const UNTRACKED: &str = "untracked";
pub const BORN_INFECTED: &str = "born-infected";
pub const INTRINSIC_MATCH: &str = "intrinsic-match";
pub const LEGIT_CHANGES: &str = "legit-changes";
pub const INSPECT_FAILED: &str = "inspect-failed";
pub const MERGE_CLEAN_RECOVERED: &str = "merge-clean-recovered";

/// A fix to a clean committed version, or a concealment-seam excision that reproduces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    pub path: SurrogateText,
    pub clean_rev: String,
    pub label: String,
    pub diff: String,
    pub clean_text: String,
    pub excised: bool,
}

/// A finding no fix can safely act on, with why and the recommended action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manual {
    pub path: SurrogateText,
    pub signature_id: String,
    pub reason: String,
    pub action: SurrogateText,
    pub line: Option<u64>,
}

/// A computed fix proved structurally safe but not corroborated by history, written only for review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggested {
    pub path: SurrogateText,
    pub signature_id: String,
    pub reason: String,
    pub action: SurrogateText,
    pub diff: String,
    pub excised_text: String,
    pub line: Option<u64>,
    pub apply_mode: String,
}

/// The remediation chosen for one finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Remedy {
    Recovery(Recovery),
    Manual(Manual),
    Suggested(Suggested),
}

/// Why a finding could not be classified: its file could not be read, or an analysis stopped.
#[derive(Debug)]
pub enum ClassifyError {
    Unreadable(io::Error),
    Analysis(AnalysisError),
}

impl fmt::Display for ClassifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClassifyError::Unreadable(error) => write!(formatter, "{error}"),
            ClassifyError::Analysis(error) => write!(formatter, "{error}"),
        }
    }
}

impl From<AnalysisError> for ClassifyError {
    fn from(error: AnalysisError) -> ClassifyError {
        ClassifyError::Analysis(error)
    }
}

impl From<saw_utils::patterns::PatternError> for ClassifyError {
    fn from(error: saw_utils::patterns::PatternError) -> ClassifyError {
        ClassifyError::Analysis(error.into())
    }
}
