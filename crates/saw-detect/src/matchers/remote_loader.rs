//! Matches code that fetches an address from the environment and runs what it returns.

use crate::extensions::{CODE_EXTS, extension_of};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;
use saw_utils::patterns::PatternError;

/// Detect a remote loader in code.
pub type DetectRemoteLoader = Box<dyn Fn(&str) -> Result<Option<&'static str>, PatternError> + Send + Sync>;

/// The matcher of remote loaders.
pub struct RemoteLoaderMatcher {
    detect: DetectRemoteLoader,
}

impl RemoteLoaderMatcher {
    /// Build the matcher over a remote-loader detection.
    pub fn new(detect: DetectRemoteLoader) -> RemoteLoaderMatcher {
        RemoteLoaderMatcher { detect }
    }
}

impl Matcher for RemoteLoaderMatcher {
    fn handles(&self) -> &'static str {
        "remote-loader"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let Some(signature) = signatures.last() else { return Ok(Vec::new()) };
        let mut findings = Vec::new();
        for path in target.files() {
            if !CODE_EXTS.contains(&extension_of(path.shown()).as_str()) {
                continue;
            }
            let Some(text) = target.read_text(&path).filter(|text| !text.is_empty()) else { continue };
            let Some(reason) = (self.detect)(&text)? else { continue };
            let mut finding = finding_of(signature, &path);
            finding.evidence = Some(reason.to_string().into());
            finding.vector = Some("remote-loader".to_string());
            finding.composed_evidence = true;
            findings.push(MatchedFinding { finding, matched_text: None });
        }
        Ok(findings)
    }
}
