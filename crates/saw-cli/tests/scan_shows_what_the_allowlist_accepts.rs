//! Tests that `saw scan` shows the findings the operator's allowlist accepts and names the rules that matched nothing.

#![cfg(unix)]

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use serde_json::Value as Json;
use support::payload_repository::{commit_the_payload, repository, saw};

/// Scan a repository holding the payload with an allowlist of these rules, giving its report and its JSON document.
fn scanned(name: &str, part: &str, rules: impl Fn(&str) -> String) -> (String, Json) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    commit_the_payload(&sandbox, &repo);
    let target = repo.join(part);
    let target = target.to_str().unwrap();
    let document = |args: &[&str]| -> Json { serde_json::from_slice(&saw(&sandbox, &repo, args, None).stdout).unwrap() };
    let signatures: Vec<String> = document(&["scan", target, "--json"])["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["signature_id"].as_str().unwrap().to_string())
        .collect();
    assert!(!signatures.is_empty());
    let config = sandbox.root().join("saw.yml");
    let written: String = signatures.iter().map(|signature| rules(signature)).collect();
    fs::write(&config, format!("allowlist:\n{written}")).unwrap();
    let config = config.to_str().unwrap();
    let report = saw(&sandbox, &repo, &["scan", target, "-c", config], None);
    (String::from_utf8(report.stdout).unwrap(), document(&["scan", target, "-c", config, "--json"]))
}

#[test]
fn an_accepted_payload_stays_in_the_report_and_out_of_the_verdict() {
    let (report, document) = scanned("accepted-shown", "", |signature| format!("  - {{signature: {signature}, path_glob: 'dist/**', reason: a sample of ours}}\n"));
    assert!(report.contains("Accepted by your allowlist") && report.contains("reason: a sample of ours") && report.contains("dist/index.js"), "{report}");
    assert!(!report.contains("matched nothing"), "{report}");
    let result = &document["results"][0];
    assert_eq!((result["verdict"].as_str(), result["findings"].as_array().map(Vec::len)), (Some("clean"), Some(0)));
    assert!(result["accepted"].as_array().is_some_and(|accepted| !accepted.is_empty()), "{document}");
    assert!(document.get("unused_allowlist_rules").is_none(), "{document}");
}

#[test]
fn a_rule_that_matches_nothing_is_named() {
    let (report, document) = scanned("accepted-unused", "", |signature| format!("  - {{signature: {signature}, path_glob: 'gone/**'}}\n"));
    assert!(report.contains("that matched nothing in this scan: ") && report.contains(" in gone/**"), "{report}");
    assert_eq!(document["results"][0]["verdict"], "infected");
    assert_eq!(document["unused_allowlist_rules"][0]["path_glob"], "gone/**");
}

#[test]
fn a_scan_of_one_folder_of_a_repository_calls_no_rule_unused() {
    let (report, document) = scanned("accepted-part", "dist", |signature| format!("  - {{signature: {signature}, path_glob: 'gone/**'}}\n"));
    assert!(!report.contains("matched nothing"), "{report}");
    assert!(document.get("unused_allowlist_rules").is_none(), "{document}");
}
