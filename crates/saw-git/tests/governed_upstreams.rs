//! Tests for carrying a new branch's upstream into the open folder: onto a remote the folder has,
//! over no setting git already reads for the branch, and for one remote with one merged ref.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::RefChange;
use saw_git::governed::upstreams::{Upstream, upstreams_of_new_branches, write_upstreams};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

const MAIN: &str = "refs/heads/main";

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

/// A folder with one commit on `main` and the remote `origin`.
fn folder(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["remote", "add", "origin", "https://example.invalid/origin.git"]);
    make(git, &repo, &["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "first"]);
    repo
}

fn upstream(branch: &str, remote: &str) -> Upstream {
    Upstream { branch: branch.into(), remote: remote.into(), merge: MAIN.into() }
}

fn setting(git: &Git, repo: &Path, key: &str) -> String {
    support::fixture_git(&git.inherited, repo, &["config", "--get-all", key], &[]).trim().to_string()
}

#[test]
fn an_upstream_on_a_remote_the_folder_has_is_written_whatever_text_git_takes_in_the_name() {
    let isolated = Isolated::new("upstreams-written").unwrap();
    let git = git_in(&isolated);
    let repo = folder(&isolated, &git);
    let branch = "feature\u{a0}name";
    assert!(write_upstreams(&git, &repo, &[upstream(branch, "origin"), upstream("local", ".")]));
    assert_eq!(setting(&git, &repo, &format!("branch.{branch}.remote")), "origin");
    assert_eq!(setting(&git, &repo, &format!("branch.{branch}.merge")), MAIN);
    assert_eq!(setting(&git, &repo, "branch.local.remote"), ".");
}

#[test]
fn an_upstream_a_settings_file_already_names_for_the_branch_is_left_alone() {
    let isolated = Isolated::new("upstreams-included").unwrap();
    let git = git_in(&isolated);
    let repo = folder(&isolated, &git);
    let included = isolated.root().join("tracking.inc");
    fs::write(&included, "[branch \"topic\"]\n\tremote = origin\n\tmerge = refs/heads/other\n").unwrap();
    make(&git, &repo, &["config", "include.path", &included.display().to_string()]);
    assert!(write_upstreams(&git, &repo, &[upstream("topic", "origin")]));
    assert_eq!(setting(&git, &repo, "branch.topic.merge"), "refs/heads/other");
    assert!(!fs::read_to_string(repo.join(".git/config")).unwrap().contains("[branch \"topic\"]"));
}

#[test]
fn an_upstream_on_a_remote_the_folder_lacks_or_one_named_with_a_dash_is_not_written() {
    let isolated = Isolated::new("upstreams-refused").unwrap();
    let git = git_in(&isolated);
    let repo = folder(&isolated, &git);
    make(&git, &repo, &["config", "remote.-dash.url", "https://example.invalid/dash.git"]);
    let odd_ref = Upstream { branch: "odd".into(), remote: "origin".into(), merge: "refs/heads/a..b".into() };
    assert!(write_upstreams(&git, &repo, &[upstream("dashed", "-dash"), upstream("elsewhere", "https://example.invalid/x.git"), odd_ref]));
    let settings = fs::read_to_string(repo.join(".git/config")).unwrap();
    assert!(!settings.contains("[branch "), "{settings}");
}

#[test]
fn a_new_branch_given_more_than_one_merged_ref_carries_no_upstream() {
    let isolated = Isolated::new("upstreams-several").unwrap();
    let git = git_in(&isolated);
    let copy = folder(&isolated, &git);
    let commit = make(&git, &copy, &["rev-parse", "HEAD"]);
    for branch in ["several", "one"] {
        make(&git, &copy, &["config", &format!("branch.{branch}.remote"), "origin"]);
        make(&git, &copy, &["config", "--add", &format!("branch.{branch}.merge"), MAIN]);
    }
    make(&git, &copy, &["config", "--add", "branch.several.merge", "refs/heads/next"]);
    let created = |branch: &str| RefChange { name: format!("refs/heads/{branch}").into_bytes(), new: commit.clone(), old: String::new() };
    assert_eq!(upstreams_of_new_branches(&git, &copy, &[created("several"), created("one")]), vec![upstream("one", "origin")]);
}
