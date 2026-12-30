//! Tests for how a finding is written.

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::json::writing::{Style, to_string};

const PLAIN: &str = r#"{"signature_id": "ghost-package", "category": "supply-chain-dep", "severity": "high", "path": "node_modules/placeholder", "description": "off-lockfile", "remediation": "manual", "line": null, "evidence": "placeholder", "vector": "supply-chain-dep", "confidence": "heuristic", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": true, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}"#;

/// The same finding as main's `json.dumps(finding.to_dict())` writes it, its path and evidence
/// each holding the lone surrogate main keeps for the byte 0xFF of a file name.
const AS_MAIN_WRITES_IT: &str = r#"{"signature_id": "ghost-package", "category": "supply-chain-dep", "severity": "high", "path": "node_modules/a\udcffb/package.json", "description": "off-lockfile", "remediation": "manual", "line": null, "evidence": "a\udcffb@1.0.0 is installed but absent from the lockfile \u2014 a postinstall may have dropped it off-lockfile", "vector": "supply-chain-dep", "confidence": "heuristic", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": true, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}"#;

fn points(text: &str) -> Vec<u32> {
    text.chars().map(u32::from).collect()
}

#[test]
fn a_finding_is_written_back_as_it_was_read() {
    let finding: Finding = serde_json::from_str(PLAIN).unwrap();
    assert_eq!(to_string(&finding, Style::LINE).unwrap(), PLAIN);
}

#[test]
fn a_path_and_evidence_holding_a_lone_surrogate_are_written_as_main_writes_them() {
    let mut finding: Finding = serde_json::from_str(PLAIN).unwrap();
    finding.path = SurrogateText::CodePoints([points("node_modules/a"), vec![0xdcff], points("b/package.json")].concat());
    let evidence = [points("a"), vec![0xdcff], points("b@1.0.0 is installed but absent from the lockfile — a postinstall may have dropped it off-lockfile")].concat();
    finding.evidence = Some(SurrogateText::CodePoints(evidence));
    assert_eq!(finding.shown_path(), format!("node_modules/a{}b/package.json", char::REPLACEMENT_CHARACTER));
    assert!(finding.shown_evidence().is_some_and(|evidence| evidence.starts_with(&format!("a{}b@1.0.0 ", char::REPLACEMENT_CHARACTER))));
    assert_eq!(to_string(&finding, Style::LINE).unwrap(), AS_MAIN_WRITES_IT);
}

#[test]
fn a_path_rewritten_after_an_exact_one_was_set_is_written_as_rewritten() {
    let mut finding: Finding = serde_json::from_str(PLAIN).unwrap();
    finding.path = SurrogateText::CodePoints([points("node_modules/a"), vec![0xdcff], points("b/package.json")].concat());
    finding.path = joined(["app".into(), finding.path.view()], "/");
    let written = to_string(&finding, Style::LINE).unwrap();
    assert!(written.contains(r#""path": "app/node_modules/a\udcffb/package.json""#), "{written}");
}

#[test]
fn text_without_a_lone_surrogate_is_written_as_plain_text() {
    let mut finding: Finding = serde_json::from_str(PLAIN).unwrap();
    finding.path = SurrogateText::Text("node_modules/placeholder".to_string());
    finding.evidence = Some(SurrogateText::from_code_points(points("placeholder")));
    assert_eq!(to_string(&finding, Style::LINE).unwrap(), PLAIN);
}

#[test]
fn went_in_and_pre_existing_are_written_only_when_set() {
    let mut finding: Finding = serde_json::from_str(PLAIN).unwrap();
    finding.went_in = None;
    finding.pre_existing = Some(true);
    let written = to_string(&finding, Style::LINE).unwrap();
    assert!(written.ends_with(r#""also_reads": [], "pre_existing": true}"#), "{written}");
    finding.pre_existing = Some(false);
    finding.outside_checked_out_history = true;
    let written = to_string(&finding, Style::LINE).unwrap();
    assert!(written.ends_with(r#""pre_existing": false, "outside_checked_out_history": true}"#), "{written}");
}

#[test]
fn findings_that_differ_in_the_files_read_alone_are_the_same_without_them() {
    let one: Finding = serde_json::from_str(PLAIN).unwrap();
    let mut other = one.clone();
    other.also_reads.push("yarn.lock".into());
    assert_ne!(one, other);
    assert_eq!(one.without_files_read(), other.without_files_read());
    other.line = Some(3);
    assert_ne!(one.without_files_read(), other.without_files_read());
}
