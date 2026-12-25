//! A payload that needs two files is confirmed in every version a commit holds the two side by side, after
//! one of them changed later.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::payload_repository::{git, repository, saw};

const LETS_TASKS_RUN: &str = "{\n  \"editor.tabSize\": 2,\n  \"task.allowAutomatic\u{54}asks\": \"on\"\n}\n";
const PLAIN_SETTINGS: &str = "{\"editor.tabSize\": 4}\n";
const STORED: &str = "still stored with the payload in this repository's history: .vscode/settings.json";

fn hidden_task() -> String {
    let presentation = r#""presentation": {"reveal": "never", "echo": false, "close": true}"#;
    format!(r#"{{"version": "2.0.0", "tasks": [{{"label": "check", "type": "shell", "command": "make lint", {presentation}, "runOptions": {{"runOn": "folder{}"}}}}]}}"#, "Open") + "\n"
}

fn commit(sandbox: &Isolated, repo: &Path, files: &[(&str, &str)], message: &str) -> String {
    for (path, text) in files {
        let path = repo.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    git(sandbox, repo, &["add", "-A"]);
    git(sandbox, repo, &["commit", "-q", "-m", message]);
    git(sandbox, repo, &["rev-parse", "HEAD"])
}

/// Commit both files, then plain settings, giving the commit before them and the last one.
fn both_then_the_settings_changed(sandbox: &Isolated, repo: &Path) -> (String, String) {
    let start = git(sandbox, repo, &["rev-parse", "HEAD"]);
    commit(sandbox, repo, &[(".vscode/settings.json", LETS_TASKS_RUN), (".vscode/tasks.json", &hidden_task())], "both");
    let last = commit(sandbox, repo, &[(".vscode/settings.json", PLAIN_SETTINGS)], "settings");
    (start, last)
}

fn pushed(sandbox: &Isolated, repo: &Path, from: &str, to: &str) -> support::Output {
    let update = format!("refs/heads/main {to} refs/heads/main {from}\n");
    saw(sandbox, repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(update.as_bytes()))
}

#[test]
fn a_history_scan_confirms_the_settings_a_commit_held_beside_the_task_after_they_changed() {
    let sandbox = Isolated::new("two-files-scan").unwrap();
    let repo = repository(&sandbox);
    commit(&sandbox, &repo, &[(".vscode/settings.json", LETS_TASKS_RUN), (".vscode/tasks.json", &hidden_task())], "both");
    let side_by_side = saw(&sandbox, &repo, &["scan", repo.to_str().unwrap(), "--json"], None);
    assert_eq!(side_by_side.code, Some(1), "{}", side_by_side.said());
    commit(&sandbox, &repo, &[(".vscode/settings.json", PLAIN_SETTINGS)], "settings");
    let done = saw(&sandbox, &repo, &["scan", repo.to_str().unwrap(), "--history", "--json"], None);
    assert!(String::from_utf8_lossy(&done.stdout).contains(STORED), "{}", String::from_utf8_lossy(&done.stdout));
}

#[test]
fn a_push_confirms_the_settings_a_commit_held_beside_the_task_and_says_so_again() {
    let sandbox = Isolated::new("two-files-push").unwrap();
    let repo = repository(&sandbox);
    let (start, last) = both_then_the_settings_changed(&sandbox, &repo);
    for _ in 0..2 {
        let done = pushed(&sandbox, &repo, &start, &last);
        assert_eq!(done.code, Some(1), "{}", done.said());
    }
}

#[test]
fn versions_no_commit_held_side_by_side_are_not_confirmed_together() {
    let sandbox = Isolated::new("two-files-apart").unwrap();
    let repo = repository(&sandbox);
    let start = git(&sandbox, &repo, &["rev-parse", "HEAD"]);
    commit(&sandbox, &repo, &[(".vscode/settings.json", LETS_TASKS_RUN)], "settings");
    commit(&sandbox, &repo, &[(".vscode/settings.json", PLAIN_SETTINGS)], "plain");
    let last = commit(&sandbox, &repo, &[(".vscode/tasks.json", &hidden_task())], "task");
    let scanned = saw(&sandbox, &repo, &["scan", repo.to_str().unwrap(), "--history", "--json"], None);
    assert!(!String::from_utf8_lossy(&scanned.stdout).contains("still stored with the payload"), "{}", String::from_utf8_lossy(&scanned.stdout));
    let done = pushed(&sandbox, &repo, &start, &last);
    assert_ne!(done.code, Some(1), "{}", done.said());
}
