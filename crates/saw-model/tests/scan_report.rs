//! Tests for what a scan report says of itself.

use saw_model::documents::scan::Verdict;
use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_utils::json::writing::{Style, to_string};

fn finding(confidence: &str, severity: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "s", "category": "c", "severity": "{severity}", "path": "p", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "{confidence}", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn result(findings: Vec<Finding>) -> ScanResult {
    serde_json::from_value(serde_json::json!({"target": "t", "source": "local"})).map(|empty: ScanResult| ScanResult { findings, ..empty }).unwrap()
}

#[test]
fn a_target_is_graded_by_the_surest_finding() {
    assert_eq!(result(vec![]).verdict(), Verdict::Clean);
    assert_eq!(result(vec![finding("residue", "low")]).verdict(), Verdict::Residue);
    assert_eq!(result(vec![finding("informational", "low")]).verdict(), Verdict::Residue);
    assert_eq!(result(vec![finding("residue", "low"), finding("heuristic", "high")]).verdict(), Verdict::Suspicious);
    assert_eq!(result(vec![finding("heuristic", "high"), finding("confirmed", "low")]).verdict(), Verdict::Infected);
}

#[test]
fn the_first_reason_is_kept_and_unchecked_merges_are_named_after_it() {
    let mut scanned = result(vec![]);
    scanned.merges_left_unchecked = Some("merges left".to_string());
    scanned.error = Some("merges left".to_string());
    assert_eq!(scanned.error_besides_unchecked_merges(), None);
    scanned.keep_first_error(Some("merges left"));
    scanned.keep_first_error(None);
    assert_eq!(scanned.error.as_deref(), Some("merges left"));
    scanned.keep_first_error(Some("unreadable"));
    scanned.keep_first_error(Some("later"));
    assert_eq!(scanned.error.as_deref(), Some("unreadable; merges left"));
}

#[test]
fn an_empty_error_is_no_error() {
    let mut scanned = result(vec![]);
    scanned.error = Some(String::new());
    let report = ScanReport { generated_at: "now".to_string(), results: vec![scanned], unused_allowlist_rules: Vec::new() };
    assert!(!report.any_error());
}

#[test]
fn findings_are_dated_and_advisories_are_not() {
    let mut scanned = result(vec![finding("confirmed", "critical")]);
    scanned.advisories = vec![finding("informational", "high")];
    scanned.stored_payload = Some(String::new());
    let document = ScanReport { generated_at: "now".to_string(), results: vec![scanned], unused_allowlist_rules: Vec::new() }.to_document();
    assert_eq!((document.summary.critical, document.summary.high, document.summary.advisories), (1, 0, 1));
    let written = to_string(&document.results[0], Style::LINE).unwrap();
    assert_eq!(written.matches(r#""went_in": null"#).count(), 1, "{written}");
    assert!(!written.contains("stored_payload") && !written.contains("informational\": ["), "{written}");
}
