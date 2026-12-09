//! Matches GitHub Actions workflows planted or impersonated for persistence: a dangerous trigger
//! whose run step reads untrusted event text, and a Dependabot-named workflow that runs code it
//! should not.

use std::sync::LazyLock;

use saw_utils::data_value::Value;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::yaml;

use crate::github_workflow::{jobs, triggers};
use crate::matchers::command_shape::{compiled, runs_downloaded_or_decoded_code};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

/// The events that run a workflow on text an outsider controls.
pub const DANGEROUS_TRIGGERS: [&str; 6] = ["pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "workflow_run"];

static INJECTION_IN_EXPRESSION: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"\bgithub\.(?:head_ref|event\.(?:issue|pull_request|comment|discussion|review|review_comment|",
        r"head_commit|commits|pages|workflow_run)\b[^}]{0,256}",
        r"\.(?:title|body|message|ref|label|name|email|page_name|default_branch|login))",
    ))
});
static SELF_HOSTED: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"\bself-hosted\b"));
static DEPENDABOT: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case("dependabot"));

/// Find the first `${{ … }}` interpolation in text that reads an untrusted event field. Takes the
/// text. Returns the interpolation, None for none, or why a search stopped.
pub fn untrusted_expression(text: &str) -> Result<Option<&str>, PatternError> {
    let mut from = 0;
    while let Some(start) = text[from..].find("${{").map(|at| from + at) {
        let Some(end) = text[start + 3..].find("}}").map(|at| start + 3 + at) else { return Ok(None) };
        let block = &text[start..end + 2];
        if compiled(&INJECTION_IN_EXPRESSION)?.is_match(block)? {
            return Ok(Some(block));
        }
        from = end + 2;
    }
    Ok(None)
}

/// List the commands a workflow's steps run. Takes the parsed workflow. Returns them in job order.
fn run_steps(document: &Value) -> Vec<String> {
    let mut runs = Vec::new();
    for job in jobs(document) {
        if let Some(Value::List(steps)) = job.get("steps") {
            runs.extend(steps.iter().filter_map(|step| step.get("run").and_then(|run| run.as_text().map(String::from))));
        }
    }
    runs
}

/// List the runner labels a workflow's jobs ask for. Takes the parsed workflow. Returns them.
fn runs_on_labels(document: &Value) -> Vec<String> {
    let mut labels = Vec::new();
    for job in jobs(document) {
        match job.get("runs-on") {
            Some(Value::Text(label)) => labels.push(label),
            Some(Value::List(items)) => labels.extend(items.iter().filter_map(|item| item.as_text().map(String::from))),
            _ => {}
        }
    }
    labels
}

/// Build a finding. Takes the signature, the path, the evidence and whether saw wrote all of it.
/// Returns the finding.
fn emit(signature: &Signature, path: &str, evidence: String, composed: bool) -> MatchedFinding {
    let mut finding = finding_of(signature, path);
    finding.evidence = Some(evidence);
    finding.vector = Some(signature.category());
    finding.composed_evidence = composed;
    MatchedFinding { finding, matched_text: None }
}

/// Tell why a Dependabot-named workflow runs what it should not. Takes its labels and run commands.
/// Returns the reason, None for none, or why a search stopped.
fn impersonation_reason(labels: &[String], runs: &[String]) -> Result<Option<&'static str>, PatternError> {
    for label in labels {
        if compiled(&SELF_HOSTED)?.is_match(label)? {
            return Ok(Some("self-hosted runs-on"));
        }
    }
    for run in runs {
        if runs_downloaded_or_decoded_code(run)? {
            return Ok(Some("a run step that downloads or decodes code and runs it"));
        }
    }
    for run in runs {
        if untrusted_expression(run)?.is_some() {
            return Ok(Some("untrusted github.event.* in run"));
        }
    }
    Ok(None)
}

/// Inspect one workflow. Takes its path, its parsed form and a lookup of signatures by kind. Returns
/// the findings, or why a search stopped.
fn inspect<'s>(path: &str, document: &Value, by_kind: &dyn Fn(&str) -> Option<&'s Signature>) -> Result<Vec<MatchedFinding>, PatternError> {
    let mut found = Vec::new();
    let runs = run_steps(document);
    if let Some(signature) = by_kind("dangerous-trigger-run-injection") {
        let mut dangerous: Vec<String> = triggers(document).into_iter().filter(|name| DANGEROUS_TRIGGERS.contains(&name.as_str())).collect();
        dangerous.sort();
        let mut expression = None;
        for run in &runs {
            if let Some(block) = untrusted_expression(run)? {
                expression = Some(block.chars().take(70).collect::<String>());
                break;
            }
        }
        if let Some(expression) = expression.filter(|_| !dangerous.is_empty()) {
            let listed = dangerous.iter().map(|name| format!("'{name}'")).collect::<Vec<String>>().join(", ");
            found.push(emit(signature, path, format!("trigger [{listed}] → run interpolates {expression}"), false));
        }
    }
    if let Some(signature) = by_kind("dependabot-impersonation") {
        let base = path.rsplit('/').next().unwrap_or(path);
        let name = document.get("name").filter(Value::is_truthy).map(|name| name.display_text()).unwrap_or_default();
        if (compiled(&DEPENDABOT)?.is_match(base)? || compiled(&DEPENDABOT)?.is_match(&name)?)
            && let Some(reason) = impersonation_reason(&runs_on_labels(document), &runs)?
        {
            found.push(emit(signature, path, format!("Dependabot-named workflow with {reason}"), true));
        }
    }
    Ok(found)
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
        for path in target.files() {
            let lowered = path.to_lowercase();
            if !format!("/{path}").contains("/.github/workflows/") || !(lowered.ends_with(".yml") || lowered.ends_with(".yaml")) {
                continue;
            }
            let document = match yaml::load(&target.read_text(&path).unwrap_or_default()) {
                Ok(document) => document,
                Err(error) if error.is_yaml_error() => continue,
                Err(error) => return Err(MatcherError::Unreadable { path, error: error.into() }),
            };
            if document.as_map().is_some() {
                findings.extend(inspect(&path, &document, &by_kind)?);
            }
        }
        Ok(findings)
    }
}
