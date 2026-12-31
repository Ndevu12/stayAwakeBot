//! One target's result: what was found there, why the scan of it is incomplete, and its verdict.

use serde::{Deserialize, Serialize};

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::documents::scan::{AcceptedFinding, ComparedBase, Confidence, Finding, JudgedBranches, TargetResult, Verdict};

/// Everything a scan found in one target, as main's `ScanResult` holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanResult {
    pub target: SurrogateText,
    pub source: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub advisories: Vec<Finding>,
    /// The findings the operator's allowlist accepts.
    #[serde(default)]
    pub accepted: Vec<AcceptedFinding>,
    #[serde(default)]
    pub notes: Vec<SurrogateText>,
    #[serde(default)]
    pub informational: Vec<Finding>,
    /// The weaknesses found, which do not count in the verdict.
    #[serde(default)]
    pub weaknesses: Vec<Finding>,
    #[serde(default)]
    pub stored_payload: Option<String>,
    #[serde(default)]
    pub merges_left_unchecked: Option<String>,
    #[serde(default)]
    pub base: Option<ComparedBase>,
    #[serde(default)]
    pub branches: Option<JudgedBranches>,
    /// The names of the folders the operator's `exclude_dirs` kept out of the scan, never written out.
    #[serde(skip)]
    pub left_out: Vec<String>,
}

impl ScanResult {
    /// Name why the scan is incomplete, apart from merge commits the history check left unchecked.
    /// Returns the error, None when it names nothing else.
    pub fn error_besides_unchecked_merges(&self) -> Option<&str> {
        let error = self.error.as_deref()?;
        if self.merges_left_unchecked.as_deref() == Some(error) { None } else { Some(error) }
    }

    /// Record why the scan is incomplete, keeping any earlier reason and naming unchecked merge
    /// commits after it. Takes the reason, None for none.
    pub fn keep_first_error(&mut self, reason: Option<&str>) {
        let Some(reason) = reason.filter(|reason| !reason.is_empty()) else { return };
        let earlier = self.error_besides_unchecked_merges().is_some_and(|error| !error.is_empty());
        if earlier || self.merges_left_unchecked.as_deref() == Some(reason) {
            return;
        }
        self.error = Some(match self.merges_left_unchecked.as_deref().filter(|merges| !merges.is_empty()) {
            Some(merges) => format!("{reason}; {merges}"),
            None => reason.to_string(),
        });
    }

    /// Grade the target. Infected only when a confirmed finding is present; suspicious when the
    /// findings are heuristic, a shape benign code can share; residue when nothing found runs.
    /// Returns the verdict.
    pub fn verdict(&self) -> Verdict {
        let any = |confidence: Confidence| self.findings.iter().any(|finding| finding.confidence == confidence);
        if self.findings.is_empty() {
            Verdict::Clean
        } else if any(Confidence::Confirmed) {
            Verdict::Infected
        } else if any(Confidence::Heuristic) {
            Verdict::Suspicious
        } else {
            Verdict::Residue
        }
    }

    /// Tell whether the target is infected. Returns the answer.
    pub fn infected(&self) -> bool {
        self.verdict() == Verdict::Infected
    }

    /// Tell whether the target is suspicious. Returns the answer.
    pub fn suspicious(&self) -> bool {
        self.verdict() == Verdict::Suspicious
    }

    /// Tell whether the target holds residue. Returns the answer.
    pub fn residue(&self) -> bool {
        self.verdict() == Verdict::Residue
    }

    /// Tell whether the target could not be fully scanned. Returns the answer.
    pub fn has_error(&self) -> bool {
        self.error.as_deref().is_some_and(|error| !error.is_empty())
    }

    /// Build the target's part of the `scan` document, as main's `to_dict` builds it: findings
    /// say when they went in, advisories and informational findings do not. Returns it.
    pub fn to_document(&self) -> TargetResult {
        let verdict = self.verdict();
        let undated = |found: &[Finding]| found.iter().map(|finding| Finding { went_in: None, ..finding.clone() }).collect();
        TargetResult {
            target: self.target.clone(),
            source: self.source.clone(),
            verdict,
            infected: verdict == Verdict::Infected,
            suspicious: verdict == Verdict::Suspicious,
            residue: verdict == Verdict::Residue,
            error: self.error.clone(),
            summary: self.summary(),
            findings: self.findings.iter().map(|finding| Finding { went_in: Some(finding.went_in.clone().flatten()), ..finding.clone() }).collect(),
            advisories: undated(&self.advisories),
            accepted: self.accepted.clone(),
            notes: self.notes.clone(),
            informational: undated(&self.informational),
            weaknesses: undated(&self.weaknesses),
            stored_payload: self.stored_payload.clone().filter(|stored| !stored.is_empty()),
            base: self.base.clone(),
            branches: self.branches.clone(),
        }
    }
}
