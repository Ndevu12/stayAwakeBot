//! Tests for the terminal scan report.

use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_present::scan_output::terminal::{COLLAPSE_CLEAN_OVER, TerminalLayout, render_terminal};
use saw_utils::encodings::surrogate_text::SurrogateText;

const PLAIN: TerminalLayout = TerminalLayout { color: false, collapse_clean_over: 0, detail: true };

fn finding(evidence: &str, composed: bool) -> Finding {
    let text = format!(
        r#"{{"signature_id": "evil-merge", "category": "evil-merge", "severity": "medium", "path": "0123456789", "description": "d", "remediation": "manual", "line": null, "evidence": {}, "vector": null, "confidence": "heuristic", "related_paths": [], "payload_paths": [], "commit_sha": "0123456789abcdef", "refs": [], "composed_evidence": {composed}, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#,
        serde_json::to_string(evidence).unwrap()
    );
    serde_json::from_str(&text).unwrap()
}

fn report(results: Vec<ScanResult>) -> ScanReport {
    ScanReport { generated_at: "t".to_string(), results, unused_allowlist_rules: Vec::new() }
}

fn target(name: &str, findings: Vec<Finding>) -> ScanResult {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": name, "source": "local"})).unwrap();
    ScanResult { findings, ..empty }
}

fn found_line(text: &str) -> &str {
    text.lines().map(str::trim).find(|line| line.starts_with("found:")).unwrap()
}

#[test]
fn a_long_finding_saw_wrote_keeps_its_ending() {
    let opening = "12 file(s) this merge added that neither side had; e.g. ".to_string() + &"src/components/x.tsx, ".repeat(12);
    let evidence = format!("{opening}; 5 of 12 still present in the working tree byte-for-byte; by dev@example.test");
    let text = render_terminal(&report(vec![target("repo", vec![finding(&evidence, true)])]), &SignatureWords::default(), PLAIN);
    let line = found_line(&text);
    assert!(line.starts_with("found: `12 file(s) this merge added"), "{line}");
    assert!(line.ends_with("…; 5 of 12 still present in the working tree byte-for-byte; by dev@example.test`"), "{line}");
    assert!(line.chars().count() <= "found: ``".len() + 300, "{line}");
}

#[test]
fn short_evidence_is_shown_whole_and_file_bytes_as_a_preview() {
    let short = "1 new file(s); still present; by dev@example.test";
    let text = render_terminal(&report(vec![target("repo", vec![finding(short, true)])]), &SignatureWords::default(), PLAIN);
    assert_eq!(found_line(&text), format!("found: `{short}`"));
    let text = render_terminal(&report(vec![target("repo", vec![finding(&"y".repeat(60), false)])]), &SignatureWords::default(), PLAIN);
    assert_eq!(found_line(&text), format!("found: `{}…`", "y".repeat(48)));
}

#[test]
fn a_lone_surrogate_in_a_path_is_shown_as_a_space() {
    let mut found = finding("short", true);
    found.commit_sha = None;
    found.path = SurrogateText::from_code_points(vec![0x61, 0xdcff, 0x62]);
    let text = render_terminal(&report(vec![target("repo", vec![found])]), &SignatureWords::default(), PLAIN);
    assert!(text.contains("  —  a b\n"), "{text}");
}

#[test]
fn a_large_scan_counts_its_clean_targets_and_points_at_the_full_report() {
    let mut results: Vec<ScanResult> = (0..COLLAPSE_CLEAN_OVER).map(|n| target(&format!("clean-{n}"), vec![])).collect();
    results.push(target("flagged", vec![finding("short", true)]));
    let layout = TerminalLayout { color: false, collapse_clean_over: COLLAPSE_CLEAN_OVER, detail: false };
    let text = render_terminal(&report(results), &SignatureWords::default(), layout);
    assert!(text.contains("… and 40 clean repositories — full inventory in the --json / -d report"), "{text}");
    assert!(text.contains("What was found in the 1 flagged repository is in the full report named below."), "{text}");
    assert!(!text.contains("clean-0"), "{text}");
}

#[test]
fn an_empty_scan_says_nothing_was_scanned() {
    let text = render_terminal(&report(vec![]), &SignatureWords::default(), PLAIN);
    assert!(text.contains("\n\nNo targets scanned.\n\nHost note: this scan checked repositories"), "{text}");
}
