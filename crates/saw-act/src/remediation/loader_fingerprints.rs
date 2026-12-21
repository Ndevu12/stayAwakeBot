//! The code-loader fingerprints a version of a file is measured against, and whether text still
//! carries the worm: a fingerprint or a dynamic-exec sink.

use saw_detect::matchers::base::{ContentCheck, build_any_loader_check};
use saw_detect::matchers::content::Corroborators;
use saw_detect::obfuscation::AnalysisError;
use saw_detect::obfuscation::exec_sink::has_exec_sink;
use saw_detect::signatures::Signature;
use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::patterns::PatternError;

/// The code-loader content fingerprints of every confidence, asked of one text at a time.
pub struct LoaderFingerprints {
    check: ContentCheck,
    corroborators: Corroborators,
}

impl LoaderFingerprints {
    /// Compile the code-loader fingerprints of the signatures.
    pub fn new(signatures: &[Signature]) -> Result<LoaderFingerprints, PatternError> {
        Ok(LoaderFingerprints { check: build_any_loader_check(signatures)?, corroborators: Corroborators::new(Box::new(|_| Ok(false))) })
    }

    /// The id of the first fingerprint the text carries, or None.
    pub fn matched(&self, text: &str) -> Result<Option<String>, PatternError> {
        self.check.check(SurrogateStr::from(text), &self.corroborators)
    }

    /// Tell whether the text carries any fingerprint.
    pub fn fires(&self, text: &str) -> Result<bool, PatternError> {
        Ok(self.matched(text)?.is_some())
    }
}

/// Tell whether text still carries the worm: a loader fingerprint or a dynamic-exec sink.
pub fn carries_payload(text: &str, fingerprints: &LoaderFingerprints) -> Result<bool, AnalysisError> {
    Ok(!text.is_empty() && (fingerprints.fires(text)? || has_exec_sink(text, false)?))
}
