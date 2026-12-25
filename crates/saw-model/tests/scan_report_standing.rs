//! Tests for how targets stand in a report and what the report says of the run.

use std::collections::BTreeSet;

use saw_model::finding::Finding;
use saw_model::fix_branch::{is_fix_branch, names_a_fix_branch};
use saw_model::scan_report::{ScanReport, ScanResult, Standing};

fn finding(category: &str, confidence: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "s", "category": "{category}", "severity": "high", "path": "p", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "{confidence}", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": [], "went_in": null}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn result(source: &str, error: Option<&str>, findings: Vec<Finding>) -> ScanResult {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": "t", "source": source})).unwrap();
    ScanResult { findings, error: error.map(str::to_string), ..empty }
}

#[test]
fn a_target_that_could_not_be_read_outranks_residue_and_clean() {
    let standing = |scanned: ScanResult| ScanReport { generated_at: String::new(), results: vec![scanned], unused_allowlist_rules: Vec::new() }.to_document().results[0].standing();
    assert_eq!(standing(result("local", Some("unread"), vec![finding("c", "residue")])), Standing::Unread);
    assert_eq!(standing(result("local", Some("unread"), vec![finding("c", "heuristic")])), Standing::Suspicious);
    assert_eq!(standing(result("local", Some(""), vec![])), Standing::Clean);
}

#[test]
fn only_confirmed_code_that_runs_in_a_local_folder_is_named() {
    let results = vec![
        result("local", None, vec![finding("code-loader", "confirmed"), finding("code-loader", "confirmed"), finding("code-loader", "heuristic")]),
        result("remote", None, vec![finding("code-loader", "confirmed")]),
    ];
    let document = ScanReport { generated_at: String::new(), results, unused_allowlist_rules: Vec::new() }.to_document();
    let found = document.code_that_runs_here(&BTreeSet::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "t".into());
    assert!(!document.fully_clean());
}

#[test]
fn saws_own_fix_branches_are_told_from_other_branches() {
    for name in ["security/auto-clean", "origin/security/auto-clean", "security/auto-clean-main", "security/auto-clean-main-2"] {
        assert!(is_fix_branch(name), "{name}");
    }
    assert!(names_a_fix_branch("security/auto-clean-main") && !names_a_fix_branch("origin/security/auto-clean-main"));
    let cut = format!("security/auto-clean-{}", "a".repeat(59));
    for name in [format!("{cut}-"), format!("{cut}."), format!("{cut}--2"), format!("origin/{cut}-")] {
        assert!(is_fix_branch(&name), "{name}");
    }
    assert!(!is_fix_branch(&format!("{cut}--x")) && !is_fix_branch(&format!("{cut}a-")));
    for name in ["main", "security/auto-clean-", "security/auto-clean--x", "security/auto-clean-a..b", "security/auto-clean-é", "security/auto-clean-x-", "origin/origin/security/auto-clean"] {
        assert!(!is_fix_branch(name), "{name}");
    }
}
