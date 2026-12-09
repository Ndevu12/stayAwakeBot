//! The engine's judgement of one subject.

use crate::documents::scan::Verdict;
use crate::finding::{Confidence, Finding};

/// The outcome of a judgement, lowest precedence first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    Clean,
    Residue,
    Suspicious,
    NotVerified,
    Infected,
}

/// Why part of a subject was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GapKind {
    /// The subject could not be read at all.
    NotRead,
    /// A file or object could not be read.
    Unreadable,
    /// A part was left out by the reading rules.
    Pruned,
    /// The budget ran out first.
    OutOfTime,
    /// The engine read less than the whole subject.
    Narrowed,
    /// A part was read and could not be checked.
    Unchecked,
}

/// One part of a subject that was not read, and what it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub kind: GapKind,
    pub detail: String,
}

/// How much of a subject was read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    pub gaps: Vec<Gap>,
}

impl Coverage {
    /// Return whether every part of the subject was read.
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }
}

/// Where a judged subject came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Local,
    Remote,
}

/// The judgement of one subject: what `main` reports as one target's result, with its coverage.
#[derive(Debug, Clone, PartialEq)]
pub struct Judgement {
    pub target: String,
    pub source: Source,
    pub findings: Vec<Finding>,
    pub advisories: Vec<Finding>,
    pub informational: Vec<Finding>,
    pub notes: Vec<String>,
    pub stored_payload: Option<String>,
    pub coverage: Coverage,
}

impl Judgement {
    /// Start the judgement of a subject with nothing found. Takes the subject's name and where it came
    /// from. Returns the judgement.
    pub fn of(target: String, source: Source) -> Judgement {
        Judgement {
            target,
            source,
            findings: Vec::new(),
            advisories: Vec::new(),
            informational: Vec::new(),
            notes: Vec::new(),
            stored_payload: None,
            coverage: Coverage::default(),
        }
    }

    /// Return the verdict the findings give. Returns infected when one is confirmed, suspicious when
    /// one is heuristic, residue when every one is residue, and clean when there are none.
    pub fn verdict(&self) -> Verdict {
        if self.findings.is_empty() {
            Verdict::Clean
        } else if self.findings.iter().any(|finding| finding.confidence == Confidence::Confirmed) {
            Verdict::Infected
        } else if self.findings.iter().any(|finding| finding.confidence == Confidence::Heuristic) {
            Verdict::Suspicious
        } else {
            Verdict::Residue
        }
    }

    /// Return the outcome, the verdict ranked with the coverage. Returns infected first, then not
    /// verified when part of the subject was not read, then the verdict.
    pub fn outcome(&self) -> Outcome {
        match self.verdict() {
            Verdict::Infected => Outcome::Infected,
            _ if !self.coverage.is_complete() => Outcome::NotVerified,
            Verdict::Suspicious => Outcome::Suspicious,
            Verdict::Residue => Outcome::Residue,
            Verdict::Clean => Outcome::Clean,
        }
    }

    /// Name each gap in the reading of the subject. Returns their details joined by semicolons, or
    /// None for a complete reading.
    pub fn error(&self) -> Option<String> {
        (!self.coverage.is_complete())
            .then(|| self.coverage.gaps.iter().map(|gap| gap.detail.as_str()).collect::<Vec<_>>().join("; "))
    }
}
