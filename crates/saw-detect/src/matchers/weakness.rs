//! Builds the finding of a weakness: saw's own evidence around a file's words, placed on a line.

use crate::matchers::{FilePath, MatchedFinding, finding_of};
use crate::signatures::Signature;

/// Gives a value shortened for evidence.
pub fn clipped(text: &str) -> String {
    let mut shown: String = text.chars().take(80).collect();
    if text.chars().count() > 80 {
        shown.push('…');
    }
    shown
}

/// Builds a finding of a weakness in a file, its evidence written by saw around the file's own words.
pub fn weakness_finding(signature: &Signature, path: &FilePath, evidence: String, line: Option<u64>) -> MatchedFinding {
    let mut finding = finding_of(signature, path);
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    finding.line = line;
    MatchedFinding { finding, matched_text: None }
}
