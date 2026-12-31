//! Matches GitHub Actions workflows: those planted or impersonated for persistence, and the weak
//! settings that let a compromised dependency or contributor reach credentials or publish images.

mod credentials;
mod images;
mod outsiders;
mod pinning;
mod steps;

use saw_utils::data_value::Value;
use saw_utils::yaml;

use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

pub use outsiders::{DANGEROUS_TRIGGERS, untrusted_expression};

/// Tells whether a path is a workflow file under `.github/workflows/`.
fn is_workflow_file(path: &FilePath) -> bool {
    let lowered = path.shown().to_lowercase();
    format!("/{}", path.shown()).contains("/.github/workflows/") && (lowered.ends_with(".yml") || lowered.ends_with(".yaml"))
}

/// The matcher of GitHub Actions workflows.
pub struct WorkflowMatcher;

impl Matcher for WorkflowMatcher {
    fn handles(&self) -> &'static str {
        "workflow-yaml"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_kind = |kind: &str| {
            signatures.iter().rev().find(|signature| signature.get("kind").is_some_and(Value::is_truthy) && signature.text("kind") == Some(kind))
        };
        let mut findings = Vec::new();
        for path in target.files().into_iter().filter(is_workflow_file) {
            let text = target.read_text(&path).unwrap_or_default();
            let document = match yaml::load(&text) {
                Ok(document) => document,
                Err(error) if error.is_yaml_error() => continue,
                Err(error) => return Err(MatcherError::Unreadable { path, error: error.into() }),
            };
            if document.as_map().is_none() {
                continue;
            }
            findings.extend(outsiders::findings(&path, &document, &by_kind)?);
            let workflow = steps::Workflow { path: &path, document: &document, text: &text };
            findings.extend(pinning::findings(&workflow, &by_kind));
            findings.extend(credentials::findings(&workflow, &by_kind));
            findings.extend(images::findings(&workflow, &by_kind));
        }
        Ok(findings)
    }
}
