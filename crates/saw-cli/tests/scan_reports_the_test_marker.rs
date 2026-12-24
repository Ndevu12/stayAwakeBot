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

/// Give what `saw fix` says and the files it leaves, for a repository made of these files beside installed packages.
fn fixed(files: &[(&str, &str)]) -> (String, Vec<String>) {
    let sandbox = Isolated::new("marker-fix").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[(".gitignore", "node_modules\ndist\n"), ("package-lock.json", "{\"lockfileVersion\": 3}\n")]);
    commit(&sandbox, &repo, files);
    for (folder, file) in [("node_modules/left", "index.js"), ("dist", "out.js")] {
        fs::create_dir_all(repo.join(folder)).unwrap();
        fs::write(repo.join(folder).join(file), "x = 1\n").unwrap();
    }
    let done = saw(&sandbox, &repo, &["fix", "."], None);
    let said = format!("{}{}", String::from_utf8_lossy(&done.stdout), done.said());
    let kept = ["node_modules/left/index.js", "dist/out.js", "package-lock.json"].iter().filter(|path| repo.join(path).exists()).map(|path| path.to_string()).collect();
    (said.replace(&repo.display().to_string(), "repo").lines().filter(|line| !line.starts_with("Security fix")).collect::<Vec<_>>().join("\n"), kept)
}

#[test]
fn a_fix_does_the_same_with_the_marker_as_with_any_other_text() {
    let autopush = ["branch_structure", ".json\ntemp_auto_", "push.bat\n"].concat();
    let payload = format!("module.exports = 1;\n{}\n", loader_line());
    let with = |text: &str| -> Vec<(String, Vec<String>)> {
        let ignored = format!("# {text}\nnode_modules\ndist\n{autopush}");
        [vec![("rehearsal.txt", text)], vec![("index.js", payload.as_str()), ("rehearsal.txt", text)], vec![(".gitignore", ignored.as_str())]].iter().map(|files| fixed(files)).collect()
    };
    let (marked, plain) = (with(&marker()), with("an ordinary line"));
    assert_eq!(marked, plain);
    assert!(marked[0].0.contains("already clean") && marked[0].1.len() == 3, "{marked:?}");
    assert!(marked[1].0.contains("prepared 2 change(s)"), "{marked:?}");
}
