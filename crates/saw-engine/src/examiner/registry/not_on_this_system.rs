//! A matcher this build cannot run on this system, which reports every folder it is asked to scan
//! as one that could not be scanned.

use saw_detect::matchers::{MatchedFinding, Matcher, MatcherError, Target};
use saw_detect::signatures::Signature;

/// Stands where a matcher this build cannot run on this system would be.
pub(super) struct NotOnThisSystem {
    /// The `matcher` name the signatures it would serve carry.
    pub(super) handles: &'static str,
    /// What could not be checked, in the operator's words.
    pub(super) unchecked: &'static str,
}

impl Matcher for NotOnThisSystem {
    fn handles(&self) -> &'static str {
        self.handles
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, _target: &dyn Target, _signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        Err(MatcherError::Unscannable(format!("{} could not be checked on this system", self.unchecked)))
    }
}
