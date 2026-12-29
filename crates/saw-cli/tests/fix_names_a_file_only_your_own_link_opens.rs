//! Tests that a fix names a payload `main` stores when only a link of your own opens it and the file is gone from your disk.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_tasks, written};
use support::payload_repository::{git, repository, saw};

const OPENED_AS: &str = "It is opened as .vscode/tasks.json, through a link in your checkout.";

/// Make a repository whose last commit stores a tasks file that only a link git does not store opens, with the file removed from the disk.
fn with_a_removed_file(name: &str, file: &str, content: &str, target: &str, at: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "user.name", "Operator"]);
    git(&sandbox, &repo, &["config", "user.email", "operator@example.invalid"]);
    written(&repo, file, content);
    committed(&sandbox, &repo);
    linked(&repo, target, at);
    fs::remove_file(repo.join(file)).unwrap();
    (sandbox, repo)
}

/// Give what a fix of the repository says.
fn fixed(sandbox: &Isolated, repo: &Path) -> String {
    saw(sandbox, repo, &["fix", "."], None).said()
}

#[test]
fn a_payload_main_stores_is_named_when_only_your_own_link_opens_it() {
    for (at, (file, target, link)) in [("tools/t.json", "../tools/t.json", ".vscode/tasks.json"), ("tools/e/tasks.json", "tools/e", ".vscode")].into_iter().enumerate() {
        let (sandbox, repo) = with_a_removed_file(&format!("fix-own-link-to-a-removed-file-{at}"), file, &payload_tasks(), target, link);
        let said = fixed(&sandbox, &repo);
        let entry = format!("• {file}  (behind-a-link)\n        'main' still stores this file.");
        assert!(said.contains(&entry) && said.contains(OPENED_AS), "{said}");
        assert!(!said.contains("'main' already clean") && !said.contains("'main' is clean"), "{said}");
    }
}

#[test]
fn a_clean_file_main_stores_is_not_named_when_only_your_own_link_opens_it() {
    let (sandbox, repo) = with_a_removed_file("fix-own-link-to-a-removed-clean-file", "tools/t.json", CLEAN_TASKS, "../tools/t.json", ".vscode/tasks.json");
    let said = fixed(&sandbox, &repo);
    assert!(!said.contains("behind-a-link") && !said.contains("still stores this file"), "{said}");
}
