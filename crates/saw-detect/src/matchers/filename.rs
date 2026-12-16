//! Matches signature patterns against file names and paths.

use crate::matchers::base::name_matches;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

/// The matcher of file names and paths.
pub struct FilenameMatcher;

impl Matcher for FilenameMatcher {
    fn handles(&self) -> &'static str {
        "filename"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let mut findings = Vec::new();
        for path in target.files() {
            let base = path.shown().rsplit('/').next().unwrap_or(path.shown());
            for signature in signatures {
                let pattern = signature.get("pattern").map(|value| value.display_text()).unwrap_or_default();
                if base == pattern || name_matches(base, &pattern) || name_matches(path.shown(), &pattern) {
                    let mut finding = finding_of(signature, &path);
                    finding.vector = Some(signature.category());
                    findings.push(MatchedFinding { finding, matched_text: None });
                }
            }
        }
        Ok(findings)
    }
}
