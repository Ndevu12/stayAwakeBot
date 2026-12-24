//! Tests for what a judgement keeps of the findings the operator's allowlist accepts.

use std::collections::HashMap;

use saw_engine::judge::{Evidence, Judgement, judge, unused_rules};
use saw_model::documents::scan::Verdict;
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_model::scan_report::ScanResult;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

fn found(signature: &str, severity: &str, path: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "{signature}", "category": "c", "severity": "{severity}", "path": "{path}", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn rules(text: &str) -> Vec<Value> {
    loads(text).unwrap().as_list().map(|items| items.iter().collect()).unwrap()
}

fn judged(findings: Vec<Finding>, rules: &[Value]) -> Judgement {
    let evidence = Evidence {
        target: "t".into(),
        source: Source::Local,
        by_matcher: HashMap::from([("content".to_string(), findings)]),
        matcher_order: vec!["content".to_string()],
        read_errors: Vec::new(),
        coverage_notes: Vec::new(),
        merges_left_unchecked: Vec::new(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    };
    judge(evidence, rules, &[])
}

#[test]
fn an_accepted_finding_is_kept_with_its_reason_and_leaves_the_verdict() {
    let rules = rules(r#"[{"signature": "s", "path_glob": "a.js", "reason": "reviewed by hand"}]"#);
    let one = judged(vec![found("s", "high", "a.js")], &rules);
    assert_eq!((one.verdict(), one.findings().len(), one.accepted().len()), (Verdict::Clean, 0, 1));
    assert_eq!(one.accepted()[0].reason.as_deref(), Some("reviewed by hand"));
    let two = judged(vec![found("s", "high", "a.js"), found("s", "high", "b.js")], &rules);
    assert_eq!((two.verdict(), two.findings().len(), two.accepted().len()), (Verdict::Infected, 1, 1));
}

#[test]
fn accepted_findings_come_most_severe_first() {
    let judged = judged(vec![found("s", "low", "a.js"), found("s", "critical", "z.js")], &rules(r#"[{"signature": "s"}]"#));
    let paths: Vec<_> = judged.accepted().iter().map(|accepted| accepted.finding.shown_path().into_owned()).collect();
    assert_eq!(paths, ["z.js", "a.js"]);
}

#[test]
fn a_reason_alone_accepts_nothing() {
    let judged = judged(vec![found("s", "high", "a.js")], &rules(r#"[{"reason": "mine", "path_glob": "**"}]"#));
    assert_eq!((judged.findings().len(), judged.accepted().len()), (1, 0));
}

#[test]
fn a_rule_is_unused_when_no_result_holds_a_finding_it_accepts() {
    let rules = rules(r#"[{"signature": "s", "path_glob": "a.js"}, {"signature": "s"}, {"signature": "gone", "reason": "old"}, {"signature": "x", "why": "?"}]"#);
    let results = [ScanResult::from(&judged(vec![found("s", "high", "a.js")], &rules)), ScanResult::from(&judged(Vec::new(), &rules))];
    let unused: Vec<_> = unused_rules(&rules, &results).into_iter().map(|rule| (rule.signature, rule.reason)).collect();
    assert_eq!(unused, [("gone".to_string(), Some("old".to_string()))]);
}
