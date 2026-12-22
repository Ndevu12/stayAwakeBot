//! Tests for refreshing the origin's copy of one branch from a repository saw owns.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::remote::fetch_origin_branch;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn repo_with_commit(isolated: &Isolated, git: &Git, name: &str, text: &str) -> (PathBuf, String) {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    fs::write(repo.join("file.txt"), text).unwrap();
    make(git, &repo, &["add", "-A"]);
    make(git, &repo, &["commit", "-q", "-m", "work"]);
    let head = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, head)
}

#[test]
fn the_origins_default_branch_is_fetched_over_ssh_into_its_remote_tracking_ref_with_its_objects() {
    let isolated = Isolated::new("fetch-origin-branch").unwrap();
    let git = git_in(&isolated);
    let (remote, remote_head) = repo_with_commit(&isolated, &git, "remote", "theirs");
    let (repo, _) = repo_with_commit(&isolated, &git, "operator", "ours");
    let ssh = isolated.folder("bin").unwrap().join("local-ssh");
    fs::write(&ssh, "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    make(&git, &repo, &["remote", "add", "origin", &format!("ssh://example.invalid{}", remote.display())]);
    make(&git, &repo, &["config", "--global", "core.sshCommand", &ssh.display().to_string()]);
    assert!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main"));
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/remotes/origin/main"]), remote_head);
    assert_eq!(make(&git, &repo, &["cat-file", "-t", &remote_head]), "commit");
    make(&git, &remote, &["commit", "-q", "--allow-empty", "-m", "more work"]);
    let moved_head = make(&git, &remote, &["rev-parse", "HEAD"]);
    assert!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main"));
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/remotes/origin/main"]), moved_head);
    assert_eq!(make(&git, &repo, &["cat-file", "-t", &moved_head]), "commit");
}

#[test]
fn an_origin_git_may_not_be_pointed_at_is_left_unfetched() {
    let isolated = Isolated::new("fetch-origin-refused").unwrap();
    let git = git_in(&isolated);
    let (remote, _) = repo_with_commit(&isolated, &git, "remote", "theirs");
    let (repo, _) = repo_with_commit(&isolated, &git, "operator", "ours");
    make(&git, &repo, &["remote", "add", "origin", &remote.display().to_string()]);
    assert!(!fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main"));
}
