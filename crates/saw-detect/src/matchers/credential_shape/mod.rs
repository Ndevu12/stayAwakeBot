//! Matches a credential committed in a file's text, in a shape its signature states as data: a
//! provider token, a private-key block, or a secret value under a credential key.

mod shape;
mod value;

use shape::Shape;

use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

const KEY_LIMIT: usize = 80;

/// The matcher of credentials committed in a file's text.
pub struct CredentialShapeMatcher;

impl Matcher for CredentialShapeMatcher {
    fn handles(&self) -> &'static str {
        "credential-shape"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let shapes = signatures.iter().map(Shape::of).collect::<Result<Vec<_>, _>>()?;
        let mut findings = Vec::new();
        for path in target.files() {
            target.deadline().stop_if_passed();
            let looking: Vec<&Shape> = shapes.iter().filter(|shape| shape.looks_in(path.shown())).collect();
            if looking.is_empty() {
                continue;
            }
            let Some(text) = target.read_text(&path).filter(|text| !text.contains('\0')) else { continue };
            let lowered = text.to_lowercase();
            for shape in looking {
                for held in shape.credentials_in(&text, &lowered)? {
                    let line = text[..held.start].matches('\n').count() + 1;
                    let mut finding = finding_of(shape.signature, &path);
                    finding.line = Some(line as u64);
                    finding.evidence = Some(path.exact_followed_by(&format!(":{line} — {} (value redacted)", named(shape.signature, held.key))));
                    finding.vector = Some(shape.signature.category());
                    finding.composed_evidence = true;
                    findings.push(MatchedFinding { finding, matched_text: None });
                }
            }
        }
        Ok(findings)
    }
}

/// Names the credential a finding holds, by the key that holds it when there is one.
fn named(signature: &Signature, key: Option<&str>) -> String {
    let credential = signature.non_empty_text("credential").unwrap_or("a credential");
    match key {
        Some(key) => format!("{} holds {credential}", key.chars().take(KEY_LIMIT).collect::<String>()),
        None => credential.to_string(),
    }
}
