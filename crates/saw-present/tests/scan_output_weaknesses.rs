//! Tests for how each report shows the weaknesses found, apart from the findings that decide the verdict.

use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_present::scan_output::json::{render_json, render_kept_json};
use saw_present::scan_output::markdown::render_markdown;
use saw_present::scan_output::sarif::render_sarif;
use saw_present::scan_output::terminal::{TerminalLayout, render_terminal};

const PLAIN: TerminalLayout = TerminalLayout { color: false, collapse_clean_over: 0, detail: true };
const EVIDENCE: &str = "app.yml:4 — ${DB_PASSWORD:…} commits a credential default (value redacted)";

fn weakness(path: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "config-credential-default", "category": "committed-secret", "severity": "high", "path": "{path}", "description": "d", "remediation": "manual", "line": 4, "evidence": "{EVIDENCE}", "vector": null, "confidence": "heuristic", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn report(weaknesses: usize) -> ScanReport {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": "repo", "source": "local"})).unwrap();
    let weaknesses = (0..weaknesses).map(|n| weakness(&format!("app{n}.yml"))).collect();
    ScanReport { generated_at: "t".to_string(), results: vec![ScanResult { weaknesses, ..empty }], unused_allowlist_rules: Vec::new() }
}

#[test]
fn the_terminal_lists_weaknesses_apart_and_the_target_stays_clean() {
    let text = render_terminal(&report(2), &SignatureWords::default(), PLAIN);
    assert!(text.contains("0 suspicious"), "{text}");
    assert!(text.contains("0 findings (0 critical, 0 high) \u{b7} 2 weaknesses"), "{text}");
    assert!(text.contains("Weaknesses (2) \u{2014} ways in to close by hand; they do not affect the verdict"), "{text}");
    assert!(text.contains("app0.yml:4") && text.contains("app1.yml:4"), "{text}");
    assert!(render_terminal(&report(1), &SignatureWords::default(), PLAIN).contains("\u{b7} 1 weakness\n"));
    assert!(!render_terminal(&report(0), &SignatureWords::default(), PLAIN).contains("eakness"));
}

#[test]
fn the_markdown_report_has_a_weaknesses_section() {
    let text = render_markdown(&report(1), &SignatureWords::default());
    assert!(text.contains("## Weaknesses"), "{text}");
    assert!(text.contains("`config-credential-default`"), "{text}");
    assert!(!render_markdown(&report(0), &SignatureWords::default()).contains("## Weaknesses"));
}

#[test]
fn the_json_document_carries_weaknesses_and_leaves_the_field_out_when_there_are_none() {
    let document: serde_json::Value = serde_json::from_str(&render_json(&report(1), &SignatureWords::default()).unwrap()).unwrap();
    let result = &document["results"][0];
    assert_eq!(result["weaknesses"][0]["signature_id"], "config-credential-default");
    assert_eq!(result["verdict"], "clean");
    let none: serde_json::Value = serde_json::from_str(&render_json(&report(0), &SignatureWords::default()).unwrap()).unwrap();
    assert!(none["results"][0].get("weaknesses").is_none());
}

#[test]
fn the_kept_report_fingerprints_a_weakness_evidence() {
    let kept: serde_json::Value = serde_json::from_str(&render_kept_json(&report(1)).unwrap()).unwrap();
    let evidence = &kept["results"][0]["weaknesses"][0]["evidence"];
    assert!(evidence.get("preview").is_some(), "{evidence}");
    assert!(!evidence.to_string().contains("value redacted"), "{evidence}");
}

#[test]
fn the_sarif_log_has_a_result_for_each_weakness() {
    let log: serde_json::Value = serde_json::from_str(&render_sarif(&report(2), &SignatureWords::default(), "1.2.3").unwrap()).unwrap();
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["ruleId"], "config-credential-default");
}
