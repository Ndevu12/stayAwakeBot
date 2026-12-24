//! Tests of the harmless test marker: what a scan reports, beside other findings and in the history, and what `saw fix` leaves.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::payload_repository::{git, loader_line, repository, saw};

const MARKER_ID: &str = "harmless-test-marker";

/// Give the marker, joined from its two parts like in the how-to page.
fn marker() -> String {
    ["SAW-HARMLESS-TEST-MARKER-", "b7e41c9a5d2f4e68"].concat()
}

fn commit(sandbox: &Isolated, repo: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(sandbox, repo, &["add", "-A"]);
    git(sandbox, repo, &["commit", "-q", "-m", "change"]);
}

/// Scan a repository, giving its verdict and each finding's signature, path and whether it is a test.
fn scanned(sandbox: &Isolated, repo: &Path, options: &[&str]) -> (String, Vec<(String, String, bool)>) {
    let done = saw(sandbox, repo, &[&["scan", ".", "--json"], options].concat(), None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let result = &document["results"][0];
    let text = |value: &Value| value.as_str().unwrap().to_string();
    let findings = result["findings"].as_array().unwrap();
    (text(&result["verdict"]), findings.iter().map(|found| (text(&found["signature_id"]), text(&found["path"]), found["test"] == true)).collect())
}

#[test]
fn the_marker_is_an_infection_marked_as_a_test_in_a_file_of_any_name() {
    let sandbox = Isolated::new("marker-alone").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("rehearsal", &marker()), ("notes.md", &format!("# Notes\n\nToday: {}.\n", marker()))]);
    let expected = ["notes.md", "rehearsal"].map(|path| (MARKER_ID.to_string(), path.to_string(), true)).to_vec();
    assert_eq!(scanned(&sandbox, &repo, &[]), ("infected".to_string(), expected));
}

#[test]
fn the_marker_adds_its_finding_and_changes_no_other_one() {
    let sandbox = Isolated::new("marker-beside").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("app.js", &loader_line())]);
    let (_, without) = scanned(&sandbox, &repo, &[]);
    assert!(!without.is_empty() && without.iter().all(|(_, _, test)| !test));
    commit(&sandbox, &repo, &[("app.js", &format!("{}\n// {}\n", loader_line(), marker()))]);
    let (verdict, with) = scanned(&sandbox, &repo, &[]);
    assert_eq!(verdict, "infected");
    let (tests, others): (Vec<_>, Vec<_>) = with.into_iter().partition(|(_, _, test)| *test);
    assert_eq!((tests, others), (vec![(MARKER_ID.to_string(), "app.js".to_string(), true)], without));
}

#[test]
fn a_marker_that_was_removed_leaves_the_repository_clean_with_its_history() {
    let sandbox = Isolated::new("marker-past").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("rehearsal.txt", &marker())]);
    commit(&sandbox, &repo, &[("rehearsal.txt", "over\n")]);
    assert_eq!(scanned(&sandbox, &repo, &["--history"]), ("clean".to_string(), Vec::new()));
}

#[test]
fn a_fix_takes_the_payload_out_and_leaves_the_marker() {
    let sandbox = Isolated::new("marker-fix").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[("index.js", &format!("module.exports = 1;\n{}\n", loader_line())), ("rehearsal.txt", &marker())]);
    let done = saw(&sandbox, &repo, &["fix", "."], None);
    let said = format!("{}{}", String::from_utf8_lossy(&done.stdout), done.said());
    assert!(said.contains("rehearsal.txt:1  (test-marker)") && said.contains("delete it when your rehearsal is over"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["show", "security/auto-clean-main:index.js"]), "module.exports = 1;");
    assert_eq!(git(&sandbox, &repo, &["show", "security/auto-clean-main:rehearsal.txt"]), marker());
}
