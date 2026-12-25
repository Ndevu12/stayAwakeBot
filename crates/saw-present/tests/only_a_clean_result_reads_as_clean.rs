//! Tests that a result with a finding, or one that was not read, is called clean nowhere: the line a
//! target finishes with, the terminal report, the Markdown report and the lines of a git hook.

use saw_model::finding::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_model::signature_words::SignatureWords;
use saw_present::hook_messages::HookReport;
use saw_present::scan_output::markdown::render_markdown;
use saw_present::scan_output::target_line::finished_target_line;
use saw_present::scan_output::terminal::{TerminalLayout, render_terminal};

const HOOK: HookReport<'static> = HookReport { shown: "repo", quoted_root: "repo", colour: false };
const DENIALS: [&str; 5] = ["not known to be clean", "are not clean", "is not clean", "Until it is cleaned", "0 clean"];

fn finding(confidence: &str) -> Finding {
    serde_json::from_value(serde_json::json!({
        "signature_id": "sample", "category": "sample", "severity": "low", "path": "a.js", "description": "d", "remediation": "manual",
        "line": null, "evidence": "e", "vector": null, "confidence": confidence, "related_paths": [], "payload_paths": [], "commit_sha": null,
        "refs": [], "composed_evidence": true, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null,
        "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null
    }))
    .unwrap()
}

fn result(confidences: &[&str], error: Option<&str>) -> ScanResult {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": "repo", "source": "local"})).unwrap();
    ScanResult { findings: confidences.iter().map(|name| finding(name)).collect(), error: error.map(str::to_string), ..empty }
}

/// Give everything an operator reads about one result, each under the name of where it is read.
fn read_about(result: &ScanResult) -> Vec<(&'static str, String)> {
    let report = ScanReport { generated_at: "t".to_string(), results: vec![result.clone()], unused_allowlist_rules: Vec::new() };
    let words = SignatureWords::default();
    let told = HOOK.told(result, &result.findings, &words).map_or_else(|| HOOK.scanned_clean(), |(_, text)| text);
    let mut read = vec![("line", finished_target_line(1, 1, result)), ("markdown", render_markdown(&report, &words)), ("hook", told)];
    for collapse_clean_over in [0, 1] {
        read.push(("terminal", render_terminal(&report, &words, TerminalLayout { color: false, collapse_clean_over, detail: true })));
    }
    read
}

/// Tell whether a text calls the result clean, the sentences that deny it and the host note set aside.
fn calls_it_clean(text: &str) -> bool {
    let kept: String = text.lines().filter(|line| !line.contains("Host note:")).collect::<Vec<_>>().join("\n");
    DENIALS.iter().fold(kept, |text, denial| text.replace(denial, "")).contains("clean")
}

#[test]
fn a_result_with_a_finding_or_unread_is_called_clean_nowhere() {
    let cases: [(&[&str], Option<&str>); 6] = [
        (&["confirmed"], None),
        (&["heuristic"], None),
        (&["residue"], None),
        (&[], Some("the folder could not be opened")),
        (&["residue"], Some("the folder could not be opened")),
        (&["heuristic"], Some("the folder could not be opened")),
    ];
    for (confidences, error) in cases {
        for (place, text) in read_about(&result(confidences, error)) {
            assert!(!calls_it_clean(&text), "{confidences:?} {error:?} in the {place}:\n{text}");
        }
    }
}

#[test]
fn a_clean_result_is_called_clean_everywhere() {
    for (place, text) in read_about(&result(&[], None)) {
        assert!(calls_it_clean(&text), "in the {place}:\n{text}");
    }
}
