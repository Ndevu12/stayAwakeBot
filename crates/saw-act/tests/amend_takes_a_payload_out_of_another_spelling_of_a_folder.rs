//! Tests that `saw fix amend` takes out the payload a link opens through another spelling of a folder, and only that file.

#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::os::unix::fs::symlink;

use amend_repository::{Repository, task_file};

const CLEAN_TASKS: &str = "{\"version\": \"2.0.0\", \"tasks\": []}\n";

/// Make a repository whose disk keeps letter case, None on a disk that shows two spellings as one folder.
fn repository_keeping_letter_case(label: &str) -> Option<Repository> {
    let repository = Repository::new(label);
    repository.write(&[("Probe/a", "1\n")]);
    let joins_spellings = repository.path.join("probe/a").exists();
    std::fs::remove_dir_all(repository.path.join("Probe")).unwrap();
    (!joins_spellings).then_some(repository)
}

/// Commit some files with a link beside them.
fn commit_linked(repository: &Repository, target: &str, at: &str, files: &[(&str, &str)]) {
    let link = repository.path.join(at);
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(target, link).unwrap();
    repository.commit("linked", files);
}

/// Tell for each commit of the branch whether it holds a file at a path.
fn is_there(repository: &Repository, path: &str) -> Vec<bool> {
    let commits = repository.git(&["rev-list", "--reverse", "main"]);
    commits.lines().map(|commit| repository.files_at(commit).contains(path)).collect()
}

#[test]
fn a_payload_in_another_spelling_of_the_folder_a_link_names_leaves_every_commit() {
    let Some(repository) = repository_keeping_letter_case("amend-spellings-named") else { return };
    repository.commit("start", &[("Tools/readme", "1\n")]);
    commit_linked(&repository, "../Tools/t.json", ".vscode/tasks.json", &[("tools/t.json", &task_file())]);
    repository.commit("later", &[("a.js", "1\n")]);
    repository.rewritten();
    assert_eq!(is_there(&repository, "tools/t.json"), [false; 3]);
    assert_eq!(is_there(&repository, "Tools/readme"), [true; 3]);
    assert_eq!(is_there(&repository, ".vscode/tasks.json"), [false, true, true]);
}

#[test]
fn your_own_file_in_another_spelling_of_a_linked_folder_stays_in_every_commit() {
    let Some(repository) = repository_keeping_letter_case("amend-spellings-own") else { return };
    repository.commit("start", &[("TOOLS/tasks.json", CLEAN_TASKS)]);
    commit_linked(&repository, "tools", ".vscode", &[("tools/tasks.json", &task_file())]);
    repository.commit("later", &[("a.js", "1\n")]);
    repository.rewritten();
    assert_eq!(is_there(&repository, "tools/tasks.json"), [false; 3]);
    assert_eq!(is_there(&repository, "TOOLS/tasks.json"), [true; 3]);
}
