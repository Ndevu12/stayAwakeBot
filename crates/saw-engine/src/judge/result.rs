//! Builds the per-target result main reports from a judgement.

use saw_model::documents::scan::TargetResult;
use saw_model::judgement::Source;
use saw_model::scan_report::ScanResult;

use super::Judgement;

impl From<&Judgement> for ScanResult {
    /// Build main's result for one target. Takes the judgement. Returns the result.
    fn from(judgement: &Judgement) -> ScanResult {
        ScanResult {
            target: judgement.target.clone(),
            source: match judgement.source {
                Source::Local => "local",
                Source::Remote => "remote",
            }
            .to_string(),
            findings: judgement.findings.clone(),
            error: judgement.error(),
            advisories: judgement.advisories.clone(),
            accepted: judgement.accepted.clone(),
            notes: judgement.notes.clone(),
            informational: judgement.informational.clone(),
            weaknesses: judgement.weaknesses.clone(),
            stored_payload: judgement.stored_payload.clone(),
            merges_left_unchecked: judgement.merges_left_unchecked.clone(),
            base: None,
            branches: judgement.branches.clone(),
            left_out: judgement.coverage.left_out.clone(),
        }
    }
}

impl From<&Judgement> for TargetResult {
    /// Build the result main prints for one target. Takes the judgement. Returns the result.
    fn from(judgement: &Judgement) -> TargetResult {
        ScanResult::from(judgement).to_document()
    }
}
