//! Tests for the order a judgement gives in: findings most severe first then by path, a tie kept in
//! the matchers' order, a checkout's residue after the sorted findings, and notes as they are added.

use std::collections::HashMap;

use saw_engine::judge::{CheckoutEvidence, Evidence, RepositoryEvidence, judge};
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

fn found(signature: &str, severity: &str, path: &str) -> Finding {
    serde_json::from_str(&format!(
        r#"{{"signature_id": "{signature}", "category": "c", "severity": "{severity}", "path": "{path}", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}}"#
    ))
    .unwrap()
}

fn evidence(by_matcher: Vec<(&str, Vec<Finding>)>) -> Evidence {
    Evidence {
        target: "t".to_string(),
        source: Source::Local,
        matcher_order: by_matcher.iter().map(|(name, _)| (*name).to_string()).collect(),
        by_matcher: by_matcher.into_iter().map(|(name, found)| (name.to_string(), found)).collect::<HashMap<_, _>>(),
        read_errors: Vec::new(),
        coverage_notes: Vec::new(),
        merges_left_unchecked: Vec::new(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    }
}

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|finding| finding.signature_id.as_str()).collect()
}

#[test]
fn findings_are_most_severe_first_then_by_path() {
    let judged = judge(evidence(vec![("content", vec![found("low-a", "low", "a.js"), found("high-b", "high", "b.js"), found("high-a", "high", "a.js")])]), &[], &[]);
    assert_eq!(ids(judged.findings()), ["high-a", "high-b", "low-a"]);
}

#[test]
fn a_tie_in_severity_and_path_keeps_the_matchers_order() {
    let first = judge(evidence(vec![("content", vec![found("from-content", "high", "a.js")]), ("filename", vec![found("from-filename", "high", "a.js")])]), &[], &[]);
    let second = judge(evidence(vec![("filename", vec![found("from-filename", "high", "a.js")]), ("content", vec![found("from-content", "high", "a.js")])]), &[], &[]);
    assert_eq!(ids(first.findings()), ["from-content", "from-filename"]);
    assert_eq!(ids(second.findings()), ["from-filename", "from-content"]);
}

#[test]
fn a_checkouts_residue_comes_after_the_sorted_findings_whatever_its_severity() {
    let mut examined = evidence(vec![("content", vec![found("low-z", "low", "z.js"), found("medium-y", "medium", "y.js")])]);
    examined.checkout = Some(CheckoutEvidence { residue: Some(found("residue", "critical", "a.js")), repository: None });
    let judged = judge(examined, &[], &[]);
    assert_eq!(ids(judged.findings()), ["medium-y", "low-z", "residue"]);
}

#[test]
fn notes_come_in_the_order_the_examination_and_the_judge_add_them() {
    let mut merged = found("merge", "critical", "a.js");
    merged.vector = Some("evil-merge".to_string());
    merged.remediation = serde_json::from_str("\"report\"").unwrap();
    merged.commit_sha = Some("0123456789abcdef".to_string());
    let mut examined = evidence(vec![("git-history", vec![merged])]);
    examined.coverage_notes = vec!["first coverage note".to_string(), "second coverage note".to_string()];
    examined.checkout = Some(CheckoutEvidence { residue: None, repository: Some(RepositoryEvidence { kept_copies: Some(Vec::new()), history_note: Some("the history note".to_string()) }) });
    let rules: Vec<Value> = loads("[{\"signature\": \"x\", \"reason\": \"y\"}]").unwrap().as_list().map(|items| items.iter().collect()).unwrap();
    let judged = judge(examined, &rules, &[]);
    let notes: Vec<String> = judged.notes().iter().map(|note| note.with_surrogates_replaced()).collect();
    assert_eq!(notes.len(), 5, "{notes:?}");
    assert_eq!(&notes[..2], ["first coverage note", "second coverage note"]);
    assert!(notes[2].starts_with("An allowlist rule for x has an unknown key (reason)"), "{notes:?}");
    assert!(notes[3].contains("0123456789"), "{notes:?}");
    assert_eq!(notes[4], "the history note");
}
