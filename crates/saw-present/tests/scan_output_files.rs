//! Tests for the scan report printed as JSON and kept as JSON, Markdown and SARIF.

use std::collections::BTreeMap;

use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_present::scan_output::json::{render_json, render_kept_json};
use saw_present::scan_output::markdown::render_markdown;
use saw_present::scan_output::sarif::render_sarif;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn finding(evidence: &str, description: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "ghost-package", "category": "supply-chain-dep", "severity": "high", "path": "a|b", "description": {}, "remediation": "manual", "line": 3, "evidence": {}, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#,
        serde_json::to_string(description).unwrap(),
        serde_json::to_string(evidence).unwrap()
    );
    serde_json::from_str(&text).unwrap()
}

fn report(target: &str, findings: Vec<Finding>, error: Option<&str>) -> ScanReport {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": target, "source": "local"})).unwrap();
    ScanReport { generated_at: "t".to_string(), results: vec![ScanResult { findings, error: error.map(str::to_string), ..empty }], unused_allowlist_rules: Vec::new() }
}

fn words() -> SignatureWords {
    let descriptions = BTreeMap::from([("ghost-package".to_string(), "its own description".to_string())]);
    SignatureWords { descriptions, ..SignatureWords::default() }
}

#[test]
fn a_kept_report_fingerprints_evidence_and_writes_empty_evidence_as_null() {
    let kept = render_kept_json(&report("t", vec![finding("payload", "d"), finding("", "d")], None)).unwrap();
    assert!(kept.contains(r#""sha256": "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5""#), "{kept}");
    assert!(kept.contains(r#""preview": "payload""#) && kept.contains(r#""len": 7"#), "{kept}");
    assert!(kept.contains(r#""evidence": null"#), "{kept}");
}

#[test]
fn printed_json_describes_a_finding_in_its_own_words_only_when_it_has_none_of_its_own() {
    let printed = render_json(&report("t", vec![finding("x", "its own description"), finding("x", "saw wrote this")], None), &words()).unwrap();
    assert!(printed.contains(r#""description": "a known-malicious package""#), "{printed}");
    assert!(printed.contains(r#""description": "saw wrote this""#), "{printed}");
}

#[test]
fn a_kept_markdown_report_fingerprints_evidence_and_keeps_table_cells_whole() {
    let markdown = render_markdown(&report("a|b", vec![finding("payload", "d")], None), &words());
    assert!(markdown.contains(r"| `a\|b` | `local` | ⚠ INFECTED | 1 | high |"), "{markdown}");
    assert!(markdown.contains("  - evidence: `'payload'`"), "{markdown}");
}

#[test]
fn a_target_that_could_not_be_scanned_is_an_error_in_sarif() {
    let log = render_sarif(&report("my repo/é", vec![], Some("unreadable")), &words(), "1.2.3").unwrap();
    assert!(log.contains(r#""id": "saw-target-not-scanned""#), "{log}");
    assert!(log.contains(r#""uri": "my%20repo/%C3%A9""#), "{log}");
    assert!(log.contains(r#""executionSuccessful": false"#) && log.contains(r#""version": "1.2.3""#), "{log}");
}

#[test]
fn evidences_that_differ_only_in_a_lone_surrogate_hash_differently() {
    let hash_of = |points: Vec<u32>| {
        let mut found = finding("x", "d");
        found.evidence = Some(SurrogateText::from_code_points(points));
        let kept = render_kept_json(&report("t", vec![found], None)).unwrap();
        let start = kept.find(r#""sha256": ""#).unwrap() + 11;
        kept[start..start + 64].to_string()
    };
    let one = hash_of(vec![0x61, 0xdcff]);
    assert_ne!(one, hash_of(vec![0x61, 0xdcfe]));
    assert_ne!(one, hash_of(vec![0x61, 0xfffd]));
    assert_eq!(one, "d76edf051366ef7ec1a4753c3d4d47852d4cd2ca107b6f078cd5f9094a62b10e", "the bytes Python's surrogatepass writes");
    assert_eq!(hash_of(vec![0x61, 0xe9]), "561951c2b8c47984b8b4b8ae1f173a03d9c703f66cf36f145e27bc6145499f74", "ordinary text hashes as main hashes it");
}

#[test]
fn a_target_whose_name_is_not_utf_8_is_written_as_named_and_stays_readable_in_markdown() {
    let mut report = report("t", vec![finding("x", "d")], Some("unreadable"));
    report.results[0].target = decoded(b"~/caf\xe9");
    let log = render_sarif(&report, &words(), "1.2.3").unwrap();
    assert!(log.contains(r#""uri": "~/caf%E9""#) && log.contains(r#""target": "~/caf\udce9""#), "{log}");
    assert!(render_json(&report, &words()).unwrap().contains(r#""target": "~/caf\udce9""#));
    assert!(render_markdown(&report, &words()).contains("| `~/caf ` | `local` |"));
}
