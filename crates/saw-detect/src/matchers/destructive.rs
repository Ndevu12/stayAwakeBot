//! Matches code that wipes the home folder.

use crate::extensions::{CODE_EXTS, extension_of};
use crate::matchers::{MatchedFinding, Matcher, Target, finding_of};
use crate::patterns::PatternError;
use crate::signatures::Signature;

const RUNNER_NOTE: &str =
    " [ephemeral CI runner: local-wipe impact limited to the disposable job — prioritise credential rotation + lateral-movement checks]";

/// What the wipe detection found in a file: whether it overwrites before deleting, and why it is a wipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WipeVerdict {
    pub secure: bool,
    pub reason: String,
}

/// Detects a home-folder wipe in code. Takes the text. Returns the verdict, or None.
pub type DetectDestructive = Box<dyn Fn(&str) -> Option<WipeVerdict> + Send + Sync>;

/// The matcher of home-folder wipes.
pub struct DestructiveMatcher {
    detect: DetectDestructive,
    ephemeral_runner: bool,
}

impl DestructiveMatcher {
    /// Build the matcher. Takes the wipe detection and whether saw runs on a disposable CI runner.
    /// Returns the matcher.
    pub fn new(detect: DetectDestructive, ephemeral_runner: bool) -> DestructiveMatcher {
        DestructiveMatcher { detect, ephemeral_runner }
    }
}

impl Matcher for DestructiveMatcher {
    fn handles(&self) -> &'static str {
        "destructive"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, PatternError> {
        let of_kind = |kind: &str| signatures.iter().rev().find(|signature| signature.get("kind").map(|value| value.python_str()).as_deref() == Some(kind));
        let plain = of_kind("destructive-home-wipe");
        let secure = of_kind("secure-home-wipe");
        if plain.is_none() && secure.is_none() {
            return Ok(Vec::new());
        }
        let note = if self.ephemeral_runner { RUNNER_NOTE } else { "" };
        let mut findings = Vec::new();
        for path in target.files() {
            if !CODE_EXTS.contains(&extension_of(&path).as_str()) {
                continue;
            }
            let Some(text) = target.read_text(&path).filter(|text| !text.is_empty()) else { continue };
            let Some(verdict) = (self.detect)(&text) else { continue };
            let chosen = if verdict.secure { secure.or(plain) } else { plain.or(secure) };
            let Some(signature) = chosen else { continue };
            let mut finding = finding_of(signature, &path);
            finding.evidence = Some(format!("{}{note}", verdict.reason));
            finding.vector = Some("destructive-wipe".to_string());
            finding.composed_evidence = true;
            findings.push(MatchedFinding { finding, matched_text: None });
        }
        Ok(findings)
    }
}
