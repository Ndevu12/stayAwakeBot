//! Tests for how each report shows the findings the operator's allowlist accepts and the rules that matched nothing.

use saw_model::documents::scan::{AcceptedFinding, AllowlistRule};
use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_present::scan_output::json::{render_json, render_kept_json};
use saw_present::scan_output::markdown::render_markdown;
use saw_present::scan_output::sarif::render_sarif;
use saw_present::scan_output::terminal::{TerminalLayout, render_terminal};

const PLAIN: TerminalLayout = TerminalLayout { color: false, collapse_clean_over: 0, detail: true };

fn finding(path: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "ghost-package", "category": "supply-chain-dep", "severity": "high", "path": "{path}", "description": "d", "remediation": "manual", "line": 3, "evidence": "payload", "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn report(accepted: usize, unused: usize) -> ScanReport {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": "repo", "source": "local"})).unwrap();
    let accepted = (0..accepted).map(|n| AcceptedFinding { finding: finding(&format!("f{n}.js")), reason: (n == 0).then(|| "reviewed\nby hand".to_string()), rules: vec![0] });
    let unused = (0..unused).map(|n| AllowlistRule { signature: format!("rule-{n}"), path_glob: Some("tests/**".to_string()), ..AllowlistRule::default() });
    ScanReport { generated_at: "t".to_string(), results: vec![ScanResult { accepted: accepted.collect(), ..empty }], unused_allowlist_rules: unused.collect() }
}

#[test]
fn the_terminal_lists_accepted_findings_apart_and_counts_none_of_them() {
    let text = render_terminal(&report(2, 0), &SignatureWords::default(), PLAIN);
    assert!(text.contains("0 findings (0 critical, 0 high) \u{b7} 2 accepted"), "{text}");
    assert!(text.contains("Accepted by your allowlist (2) \u{2014} these do not count in the verdict"), "{text}");
    assert!(text.contains("f0.js:3  \u{2014}  reason: reviewed by hand\n"), "{text}");
    assert!(text.lines().any(|line| line.ends_with("f1.js:3")), "{text}");
    assert!(!render_terminal(&report(0, 0), &SignatureWords::default(), PLAIN).contains("ccepted"));
}

#[test]
fn a_long_list_ends_with_how_many_more_there_are() {
    let text = render_terminal(&report(25, 7), &SignatureWords::default(), PLAIN);
    assert!(text.contains("and 5 more, in the --json report"), "{text}");
    assert!(text.contains("Allowlist rules that matched nothing in this scan: rule-0 in tests/**, ") && text.contains("rule-4 in tests/**, 2 more, in the --json report"), "{text}");
}

#[test]
fn markdown_lists_accepted_findings_and_one_unused_rule() {
    let markdown = render_markdown(&report(1, 1), &SignatureWords::default());
    assert!(markdown.contains("## Accepted by your allowlist (1)"), "{markdown}");
    assert!(markdown.contains("Allowlist rule that matched nothing in this scan: `rule-0` in `tests/**`"), "{markdown}");
}

#[test]
fn json_gives_accepted_findings_and_unused_rules_and_a_kept_report_fingerprints_the_evidence() {
    let printed: serde_json::Value = serde_json::from_str(&render_json(&report(1, 1), &SignatureWords::default()).unwrap()).unwrap();
    let accepted = &printed["results"][0]["accepted"][0];
    assert_eq!((accepted["path"].as_str(), accepted["evidence"].as_str(), accepted["reason"].as_str()), (Some("f0.js"), Some("payload"), Some("reviewed\nby hand")));
    assert_eq!(printed["summary"]["findings"], 0);
    assert_eq!(printed["unused_allowlist_rules"], serde_json::json!([{"signature": "rule-0", "path_glob": "tests/**"}]));
    let kept: serde_json::Value = serde_json::from_str(&render_kept_json(&report(1, 0)).unwrap()).unwrap();
    assert_eq!(kept["results"][0]["accepted"][0]["evidence"]["len"], 7, "{kept}");
}

#[test]
fn sarif_holds_no_accepted_finding() {
    let log = render_sarif(&report(1, 0), &SignatureWords::default(), "1.2.3").unwrap();
    assert!(!log.contains("f0.js"), "{log}");
}
