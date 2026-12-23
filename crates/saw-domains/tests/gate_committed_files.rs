//! The workflows and local actions a gate is planned from are read from the commit named, never from the
//! working tree.

#[path = "../../saw-git/tests/support/mod.rs"]
mod fixtures;

use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::gate::CommittedFiles;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

fn run(git: &Git, repo: &Path, args: &[&str]) {
    fixtures::fixture_git(&git.inherited, repo, args, &[]);
}

/// A repository whose main holds a workflow, an empty one, a local action and a submodule entry, its working tree changed after the commit.
fn repository(isolated: &Isolated) -> (Git, PathBuf) {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("app").unwrap();
    run(&git, &repo, &["init", "-q", "-b", "main"]);
    for (path, text) in [(".github/workflows/ci.yml", "on: push\n"), (".github/workflows/empty.yml", ""), (".github/workflows/notes.txt", "no\n"), ("actions/scan/action.yml", "runs: {}\n")] {
        fs::create_dir_all(repo.join(path).parent().unwrap()).unwrap();
        fs::write(repo.join(path), text).unwrap();
    }
    run(&git, &repo, &["add", "-A"]);
    run(&git, &repo, &["update-index", "--add", "--cacheinfo", &format!("160000,{},vendored", "a".repeat(40))]);
    run(&git, &repo, &["-c", "user.name=T", "-c", "user.email=t@t.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "first"]);
    fs::write(repo.join(".github/workflows/ci.yml"), "changed\n").unwrap();
    fs::write(repo.join(".github/workflows/new.yml"), "on: push\n").unwrap();
    (git, repo)
}

#[test]
fn a_commits_workflows_are_read_as_it_stores_them() {
    let isolated = Isolated::new("committed-workflows").unwrap();
    let (git, repo) = repository(&isolated);
    let workflows = CommittedFiles::at(&git, &repo, "main").unwrap().workflows().unwrap();
    let read: Vec<(String, &str)> = workflows.iter().map(|(path, text)| (path.with_surrogates_replaced(), text.as_str())).collect();
    assert_eq!(read, [(".github/workflows/ci.yml".to_string(), "on: push\n")]);
    assert!(CommittedFiles::at(&git, &repo, "gone").unwrap().workflows().unwrap().is_empty());
}

#[test]
fn a_local_action_is_read_from_the_commit_and_one_in_a_submodule_is_named_unread() {
    let isolated = Isolated::new("committed-action").unwrap();
    let (git, repo) = repository(&isolated);
    let files = CommittedFiles::at(&git, &repo, "main").unwrap();
    assert_eq!(files.local_action("./actions/scan"), Ok(Some("runs: {}\n".to_string())));
    assert_eq!((files.local_action("./actions/other"), files.local_action("./../outside"), files.unread()), (Ok(None), Ok(None), None));
    let missed = "vendored/scan/action.yml on main".to_string();
    assert_eq!((files.local_action("./vendored/scan"), files.unread()), (Err(missed.clone()), Some(missed)));
}
