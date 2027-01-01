//! A finding whose signature claims a weakness is reported apart, and the verdict stays the same.

use std::collections::HashMap;

use saw_detect::signatures::Signature;
use saw_engine::judge::{Evidence, Judgement, judge};
use saw_model::documents::scan::Verdict;
use saw_model::finding::Finding;
use saw_model::judgement::Source;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::yaml;

const FOUND: &str = r#"{"signature_id": "sig-weak", "category": "committed-secret", "severity": "high", "path": "app.yml", "description": "d", "remediation": "manual", "line": 3, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}"#;

/// Give a signature with this id, stated confidence and, when given, claim.
fn signature(id: &str, confidence: &str, claim: Option<&str>) -> Signature {
    let claim = claim.map(|claim| format!("claim: {claim}\n")).unwrap_or_default();
    Signature::new(yaml::load(&format!("id: {id}\ncategory: c\nseverity: high\nmatcher: content\ndescription: d\nconfidence: {confidence}\n{claim}")).unwrap())
}

/// Judge one finding of a signature with this id against these signatures and allowlist rules.
fn judged(signature_id: &str, signatures: &[Signature], rules: &str) -> Judgement {
    let mut finding: Finding = serde_json::from_str(FOUND).unwrap();
    finding.signature_id = signature_id.to_string();
    let rules: Vec<Value> = loads(rules).unwrap().as_list().map(|items| items.iter().collect()).unwrap();
    let evidence = Evidence {
        target: "t".into(),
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
    judge(evidence, &rules, &signatures.iter().collect::<Vec<_>>())
}

#[test]
fn a_weakness_is_reported_apart_and_the_target_stays_clean() {
    let judgement = judged("sig-weak", &[signature("sig-weak", "heuristic", Some("weakness"))], "[]");
    assert_eq!((judgement.findings().len(), judgement.weaknesses().len()), (0, 1));
    assert_eq!(judgement.verdict(), Verdict::Clean);
}

#[test]
fn a_confirmed_weakness_leaves_the_verdict_clean_too() {
    let judgement = judged("sig-weak", &[signature("sig-weak", "confirmed", Some("weakness"))], "[]");
    assert_eq!(judgement.weaknesses().len(), 1);
    assert_eq!(judgement.verdict(), Verdict::Clean);
}

#[test]
fn a_carrier_signature_decides_the_verdict_like_any_other_confirmed_one() {
    let carrier = Signature::new(yaml::load("id: sig-carrier\ncategory: c\nseverity: high\nmatcher: content\ndescription: d\nconfidence: confirmed\ncarrier: true\n").unwrap());
    let judgement = judged("sig-carrier", &[carrier], "[]");
    assert_eq!((judgement.findings().len(), judgement.weaknesses().len()), (1, 0));
    assert_eq!(judgement.verdict(), Verdict::Infected);
}

#[test]
fn a_finding_whose_signature_claims_nothing_still_decides_the_verdict() {
    let judgement = judged("sig-other", &[signature("sig-other", "heuristic", None)], "[]");
    assert_eq!((judgement.findings().len(), judgement.weaknesses().len()), (1, 0));
    assert_eq!(judgement.verdict(), Verdict::Suspicious);
}

#[test]
fn the_allowlist_accepts_a_weakness_by_its_signature() {
    let judgement = judged("sig-weak", &[signature("sig-weak", "heuristic", Some("weakness"))], r#"[{"signature": "sig-weak"}]"#);
    assert_eq!((judgement.weaknesses().len(), judgement.accepted().len()), (0, 1));
}
