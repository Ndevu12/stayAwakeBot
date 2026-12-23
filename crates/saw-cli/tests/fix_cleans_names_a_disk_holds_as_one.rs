//! A fix cleans two names a disk may hold as one each by its own content, in the branch and in the folder.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::payload_repository::{git, repository, saw};

const FIX_BRANCH: &str = "security/auto-clean-main";
const TASKS: &str = ".vscode/tasks.json";

/// Build a task that runs a file kept as a font when the folder opens, from its pieces.
fn payload_task() -> String {
    let run = ["node ./public/fonts/fa-solid-", "400.woff2"].concat();
    let when = ["folder", "Open"].concat();
    format!(r#"{{"version": "2.0.0", "tasks": [{{"label": "x", "type": "shell", "command": "{run}", "runOptions": {{"runOn": "{when}"}}}}]}}"#)
}

/// Make a repository that tracks these files under exactly these names, checked out in this order.
fn tracking(sandbox: &Isolated, files: &[(&str, &str)]) -> PathBuf {
    let repo = repository(sandbox);
    for (path, content) in files {
        let written = sandbox.file("content", content.as_bytes()).unwrap();
        let object = git(sandbox, &repo, &["hash-object", "-w", "--no-filters", &written.display().to_string()]);
        git(sandbox, &repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{object},{path}")]);
    }
    git(sandbox, &repo, &["commit", "-q", "-m", "files"]);
    git(sandbox, &repo, &["reset", "-q", "--hard"]);
    repo
}

/// Name each file the fix's branch stores.
fn in_the_branch(sandbox: &Isolated, repo: &Path) -> Vec<String> {
    git(sandbox, repo, &["ls-tree", "-r", "--name-only", FIX_BRANCH]).lines().map(str::to_string).collect()
}

/// Tell whether a file in the folder holds the task.
fn holds_the_task(repo: &Path) -> bool {
    [".VSCODE/tasks.json", TASKS].iter().any(|path| fs::read_to_string(repo.join(path)).is_ok_and(|text| text == payload_task()))
}

#[test]
fn a_payload_is_taken_out_of_the_folder_under_whichever_name_the_disk_shows() {
    let sandbox = Isolated::new("fix-one-place-payload").unwrap();
    let repo = tracking(&sandbox, &[(".VSCODE/tasks.json", "{}\n"), (TASKS, &payload_task())]);
    assert!(holds_the_task(&repo));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
    assert_eq!(in_the_branch(&sandbox, &repo), [".VSCODE/tasks.json", "index.js"], "{said}");
}

#[test]
fn a_lockfile_under_a_folder_spelled_two_ways_is_removed_with_a_payload() {
    let sandbox = Isolated::new("fix-one-place-lockfile").unwrap();
    let files = [(TASKS, payload_task()), ("Web/a.txt", "yours\n".to_string()), ("web/package-lock.json", "{\"lockfileVersion\": 3}\n".to_string())];
    let repo = tracking(&sandbox, &files.each_ref().map(|(path, content)| (*path, content.as_str())));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!repo.join("web/package-lock.json").exists() && repo.join("Web/a.txt").exists(), "{said}");
    assert_eq!(in_the_branch(&sandbox, &repo), ["Web/a.txt", "index.js"], "{said}");
}
