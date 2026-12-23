//! A finding as a SARIF rule and result.

use saw_model::documents::scan::{Finding, TargetResult};
use saw_model::scan_report::folder_and_path;
use saw_model::signature_words::SignatureWords;
use saw_utils::data_value::Value;

use super::{entries, location_fingerprint};
use crate::scan_output::redaction::fingerprint;
use crate::scan_output::words::described;

/// Describe one signature as a SARIF rule. Takes a finding of it and the signatures' words. Returns
/// the rule.
pub fn rule(finding: &Finding, words: &SignatureWords) -> Value {
    let said = described(words, &finding.signature_id, &finding.category, &finding.description);
    let category = &finding.category;
    let tags = if category.is_empty() { Vec::new() } else { vec![Value::plain_text(category)] };
    entries(vec![
        ("id", Value::plain_text(&finding.signature_id)),
        ("name", Value::plain_text(&rule_name(&finding.signature_id))),
        ("shortDescription", entries(vec![("text", Value::plain_text(said))])),
        ("fullDescription", entries(vec![("text", Value::plain_text(said))])),
        ("help", entries(vec![("text", Value::plain_text(&format!("{said}. Run `saw scan` in the repository for the full report, and `saw fix` to remove what saw can.")))])),
        ("defaultConfiguration", entries(vec![("level", Value::plain_text(level(finding)))])),
        ("properties", entries(vec![("category", Value::plain_text(category)), ("tags", Value::list(tags))])),
    ])
}

/// Map one finding to a SARIF result. Takes its target's result, the finding, the index of its rule
/// and the signatures' words. Returns the result.
pub fn result(target: &TargetResult, finding: &Finding, rule_index: usize, words: &SignatureWords) -> Value {
    let uri = if target.source == "remote" { folder_and_path(&target.target, &finding.path) } else { finding.path.clone() };
    let mut physical = vec![("artifactLocation", entries(vec![("uri", Value::text(uri))]))];
    if let Some(line) = finding.line {
        physical.push(("region", entries(vec![("startLine", Value::Integer(line as i64))])));
    }
    let vector = finding.vector.as_deref().map_or(Value::Null, Value::plain_text);
    entries(vec![
        ("ruleId", Value::plain_text(&finding.signature_id)),
        ("ruleIndex", Value::Integer(rule_index as i64)),
        ("level", Value::plain_text(level(finding))),
        ("message", entries(vec![("text", Value::plain_text(&message(finding, words)))])),
        ("locations", Value::list(vec![entries(vec![("physicalLocation", entries(physical))])])),
        ("partialFingerprints", location_fingerprint(&finding.signature_id, &finding.path, finding.line)),
        (
            "properties",
            entries(vec![
                ("severity", Value::plain_text(finding.severity.name())),
                ("confidence", Value::plain_text(finding.confidence.name())),
                ("category", Value::plain_text(&finding.category)),
                ("vector", vector),
                ("remediation", Value::plain_text(finding.remediation.name())),
                ("target", Value::text(target.target.clone())),
                ("source", Value::plain_text(&target.source)),
            ]),
        ),
    ])
}

/// Say what a finding is, with its evidence fingerprinted after it when it has any.
fn message(finding: &Finding, words: &SignatureWords) -> String {
    let said = described(words, &finding.signature_id, &finding.category, &finding.description);
    match finding.evidence.as_ref().filter(|evidence| !evidence.view().is_empty()) {
        Some(evidence) => format!("{said}\n\nEvidence (redacted): {}", fingerprint(evidence).shown()),
        None => said.to_string(),
    }
}

/// The SARIF level of a finding's severity: critical and high are errors, medium a warning, the rest
/// notes.
fn level(finding: &Finding) -> &'static str {
    match finding.severity.name() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// Name a rule from its signature id, each part capitalized and joined, as GitHub shows a rule's
/// name beside its id. Takes the id. Returns the name, the id itself when it has no parts.
fn rule_name(signature_id: &str) -> String {
    let name: String = signature_id
        .replace('_', "-")
        .split('-')
        .map(|part| {
            let mut letters = part.chars();
            letters.next().map(|first| first.to_uppercase().chain(letters.flat_map(char::to_lowercase)).collect::<String>()).unwrap_or_default()
        })
        .collect();
    if name.is_empty() { signature_id.to_string() } else { name }
}
