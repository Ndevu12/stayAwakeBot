//! `saw fix amend` leaves your commits alone when a link in them opens an infected file only your staged changes hold.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::os::unix::fs::symlink;

use amend_repository::{Repository, task_file};

const LINK: &str = ".vscode/tasks.json";
const FILE: &str = "tools/t.json";

/// Make a repository whose second commit holds a link to a file it does not store, and write the infected file the link opens.
fn linked(label: &str, ignore: &str, target: &str) -> Repository {
    let repository = Repository::new(label);
    repository.commit("start", &[(".gitignore", ignore)]);
    std::fs::create_dir_all(repository.path.join(".vscode")).unwrap();
    symlink(target, repository.path.join(LINK)).unwrap();
    repository.commit("link", &[]);
    let opened = repository.path.join(".vscode").join(target);
    std::fs::create_dir_all(opened.parent().unwrap()).unwrap();
    std::fs::write(opened, task_file()).unwrap();
    repository
}

/// Make a repository whose committed link climbs out of a linked folder to an ignored infected file, with a file of your own
/// staged at the path the link's text names.
fn climbing_a_linked_folder(label: &str) -> Repository {
    let repository = Repository::new(label);
    std::fs::create_dir_all(repository.path.join("deep/folder")).unwrap();
    symlink("deep/folder", repository.path.join("x")).unwrap();
    repository.commit("start", &[(".gitignore", "deep/\n")]);
    std::fs::create_dir_all(repository.path.join(".vscode")).unwrap();
    symlink(format!("../x/../{FILE}"), repository.path.join(LINK)).unwrap();
    repository.commit("link", &[]);
    std::fs::create_dir_all(repository.path.join("deep/tools")).unwrap();
    std::fs::write(repository.path.join("deep").join(FILE), task_file()).unwrap();
    repository.write(&[(FILE, "{}\n")]);
    repository.git(&["add", FILE]);
    repository
}

/// Tell for each commit of the branch whether it holds something at a path.
fn is_there(repository: &Repository, path: &str) -> Vec<bool> {
    let commits = repository.git(&["rev-list", "--reverse", "main"]);
    commits.lines().map(|commit| repository.files_at(commit).contains(path)).collect()
}

#[test]
fn a_committed_link_to_a_staged_file_stays_in_every_commit() {
    let repository = linked("amend-link-to-a-staged-file", "", &format!("../{FILE}"));
    repository.git(&["add", FILE]);
    let commits_before = repository.git(&["rev-list", "main"]);
    let outcome = repository.outcome();
    assert_eq!(repository.git(&["rev-list", "main"]), commits_before, "{:?}", outcome.as_ref().err().map(|refused| &refused.reasons));
    assert_eq!(is_there(&repository, LINK), [false, true]);
}

#[test]
fn a_committed_link_to_an_ignored_or_outside_file_still_leaves_every_commit() {
    for (at, (ignore, target)) in [("tools/\n", format!("../{FILE}")), ("", "../../t.json".to_string())].into_iter().enumerate() {
        let repository = linked(&format!("amend-link-to-an-unstored-file-{at}"), ignore, &target);
        _ = repository.outcome();
        assert_eq!(is_there(&repository, LINK), [false, false], "{target}");
    }
}

#[test]
fn a_committed_link_that_climbs_out_of_a_folder_it_names_still_leaves_every_commit() {
    let repository = climbing_a_linked_folder("amend-link-climbing-a-linked-folder");
    _ = repository.outcome();
    assert_eq!(is_there(&repository, LINK), [false, false]);
}
