//! Tests for how the allowlist accepts a finding by its evidence.

use std::collections::HashMap;

use saw_engine::judge::{Evidence, judge};
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

const FOUND: &str = r#"{"signature_id": "sig-evidence", "category": "c", "severity": "high", "path": "e.js", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}"#;

fn found_with_evidence(evidence: &SurrogateText) -> Finding {
    let mut finding: Finding = serde_json::from_str(FOUND).unwrap();
    finding.evidence = Some(evidence.clone());
    finding
}

/// Judge one finding against one rule given as JSON. Returns how many findings the allowlist left.
fn left_after(finding: Finding, rule: &str) -> usize {
    let rules: Vec<Value> = loads(&format!("[{rule}]")).unwrap().as_list().map(|items| items.iter().collect()).unwrap();
    let evidence = Evidence {
        target: "t".to_string(),
        source: Source::Local,
        by_matcher: HashMap::from([("content".to_string(), vec![finding])]),
        matcher_order: vec!["content".to_string()],
        read_errors: Vec::new(),
        coverage_notes: Vec::new(),
        merges_left_unchecked: Vec::new(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    };
    let judged = judge(evidence, &rules, &[]);
    judged.findings().len() + judged.advisories().len() + judged.informational().len()
}

fn lone_surrogate_evidence() -> SurrogateText {
    SurrogateText::CodePoints(vec![u32::from('a'), 0xDCFF, u32::from('b')])
}

#[test]
fn evidence_holding_a_lone_surrogate_is_accepted_by_a_rule_naming_it_exactly() {
    let rule = r#"{"signature": "sig-evidence", "evidence": "a\udcffb"}"#;
    assert_eq!(left_after(found_with_evidence(&lone_surrogate_evidence()), rule), 0);
}

#[test]
fn evidence_holding_a_lone_surrogate_is_not_accepted_by_a_rule_naming_its_replaced_form() {
    let rule = r#"{"signature": "sig-evidence", "evidence": "a\ufffdb"}"#;
    assert_eq!(left_after(found_with_evidence(&lone_surrogate_evidence()), rule), 1);
}

#[test]
fn evidence_holding_the_replacement_character_is_accepted_by_a_rule_naming_it() {
    let rule = r#"{"signature": "sig-evidence", "evidence": "a\ufffdb"}"#;
    assert_eq!(left_after(found_with_evidence(&SurrogateText::Text("a\u{FFFD}b".to_string())), rule), 0);
    let lone = r#"{"signature": "sig-evidence", "evidence": "a\udcffb"}"#;
    assert_eq!(left_after(found_with_evidence(&SurrogateText::Text("a\u{FFFD}b".to_string())), lone), 1);
}

fn found_at(path: SurrogateText) -> Finding {
    let mut finding: Finding = serde_json::from_str(FOUND).unwrap();
    finding.path = path;
    finding
}

#[test]
fn a_path_glob_naming_the_replacement_character_accepts_no_path_holding_a_lone_surrogate() {
    let replaced = r#"{"signature": "sig-evidence", "path_glob": "a�*"}"#;
    assert_eq!(left_after(found_at(lone_surrogate_evidence()), replaced), 1);
    assert_eq!(left_after(found_at(SurrogateText::Text("a\u{FFFD}b".to_string())), replaced), 0);
    let any_one = r#"{"signature": "sig-evidence", "path_glob": "a?b"}"#;
    assert_eq!(left_after(found_at(lone_surrogate_evidence()), any_one), 0);
}

#[test]
fn a_path_glob_naming_a_lone_surrogate_accepts_the_path_holding_it() {
    let exact = r#"{"signature": "sig-evidence", "path_glob": "a\udcffb"}"#;
    assert_eq!(left_after(found_at(lone_surrogate_evidence()), exact), 0);
    assert_eq!(left_after(found_at(SurrogateText::Text("a\u{FFFD}b".to_string())), exact), 1);
    let ranged = r#"{"signature": "sig-evidence", "path_glob": "a[\udc80-\udcff]*"}"#;
    assert_eq!(left_after(found_at(lone_surrogate_evidence()), ranged), 0);
    assert_eq!(left_after(found_at(SurrogateText::Text("a\u{FFFD}b".to_string())), ranged), 1);
}

/// The finding for a payload a commit wrote at a path the tree no longer holds.
fn payload_a_commit_wrote(path: &str) -> Finding {
    let mut finding = found_at(SurrogateText::Text(path.to_string()));
    finding.signature_id = "gitignore-autopush-markers".to_string();
    finding.vector = Some("commit-payload".to_string());
    finding.commit_sha = Some("0123456789abcdef0123456789abcdef01234567".to_string());
    finding
}

#[test]
fn a_payload_a_commit_wrote_is_accepted_by_a_rule_naming_the_path_it_was_written_at() {
    let rule = r#"{"signature": "gitignore-autopush-markers", "path_glob": "tests/**"}"#;
    assert_eq!(left_after(payload_a_commit_wrote("tests/bots/security/fixtures/infected/.gitignore"), rule), 0);
    assert_eq!(left_after(payload_a_commit_wrote(".gitignore"), rule), 1);
}
