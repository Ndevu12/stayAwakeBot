//! Tests for a payload a repository commits under `dist/`: `saw scan`, a clone, a pull and a push
//! each find it.

#![cfg(unix)]

mod support;

use saw_platform::sandbox::Isolated;
use support::payload_repository::{NO_COMMIT, commit_the_payload, git, repository, saw};

#[test]
fn a_scan_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-scan").unwrap();
    let repo = repository(&sandbox);
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["scan", repo.to_str().unwrap(), "--json"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(String::from_utf8_lossy(&done.stdout).contains("dist/index.js"));
}

#[test]
fn a_clone_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-clone").unwrap();
    let repo = repository(&sandbox);
    let head = commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-checkout", NO_COMMIT, &head, "1"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_pull_finds_a_payload_committed_under_dist_after_a_clean_clone() {
    let sandbox = Isolated::new("dist-pull").unwrap();
    let repo = repository(&sandbox);
    let first = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    let clone = saw(&sandbox, &repo, &["hook", "run", "post-checkout", NO_COMMIT, &first, "1"], None);
    assert_eq!(clone.code, Some(0), "{}", clone.said());
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-merge", "0"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_pull_with_no_record_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-pull-whole").unwrap();
    let repo = repository(&sandbox);
    commit_the_payload(&sandbox, &repo);
    let done = saw(&sandbox, &repo, &["hook", "run", "post-merge", "0"], None);
    assert_eq!(done.code, Some(1), "{}", done.said());
}

#[test]
fn a_push_finds_a_payload_committed_under_dist() {
    let sandbox = Isolated::new("dist-push").unwrap();
    let repo = repository(&sandbox);
    let head = commit_the_payload(&sandbox, &repo);
    let pushed = format!("refs/heads/main {head} refs/heads/main {NO_COMMIT}\n");
    let done = saw(&sandbox, &repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()));
    assert_eq!(done.code, Some(1), "{}", done.said());
}
