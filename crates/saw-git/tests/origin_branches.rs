//! Tests for listing and deleting branches on a checkout's origin over git's own SSH transport, with a
//! stand-in `ssh` that runs the far side on this machine.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::branch_deletion::BranchTip;
use saw_git::remote::{OriginFetch, delete_origin_branch, fetch_origin_branch, origin_branches_starting};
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

fn repo_with_branches(isolated: &Isolated, git: &Git, name: &str, branches: &[&str]) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    make(git, &repo, &["commit", "-q", "--allow-empty", "-m", "work"]);
    for branch in branches {
        make(git, &repo, &["branch", branch]);
    }
    repo
}

/// An operator checkout whose origin is reached over SSH by a stand-in that runs the far side here.
fn checkout_with_ssh_origin(isolated: &Isolated, git: &Git, origin: &Path) -> PathBuf {
    let ssh = isolated.folder("bin").unwrap().join("local-ssh");
    fs::write(&ssh, "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let repo = repo_with_branches(isolated, git, "operator", &[]);
    make(git, &repo, &["remote", "add", "origin", &format!("ssh://example.invalid{}", origin.display())]);
    make(git, &repo, &["config", "--global", "core.sshCommand", &ssh.display().to_string()]);
    repo
}

#[test]
fn the_origins_fix_branches_are_listed_and_one_is_deleted_over_ssh() {
    let isolated = Isolated::new("origin-branches-ssh").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean", "security/auto-clean-main", "feature"]);
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    let listed = origin_branches_starting(&git, &repo, "security/auto-clean");
    let commit = make(&git, &origin, &["rev-parse", "main"]);
    assert_eq!(listed, Some(["security/auto-clean", "security/auto-clean-main"].map(|name| BranchTip { name: name.to_string(), commit: commit.clone() }).to_vec()));
    let stale = BranchTip { name: "security/auto-clean".to_string(), commit: "1".repeat(40) };
    assert!(!delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &stale));
    assert!(delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &BranchTip { commit, ..stale }));
    assert_eq!(make(&git, &origin, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "feature\nmain\nsecurity/auto-clean-main");
}

#[test]
fn a_branch_that_only_names_another_is_not_listed() {
    let isolated = Isolated::new("origin-branches-alias").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean-main"]);
    make(&git, &origin, &["symbolic-ref", "refs/heads/current", "refs/heads/security/auto-clean-main"]);
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    make(&git, &repo, &["config", "--global", "ssh.variant", "ssh"]);
    let listed = origin_branches_starting(&git, &repo, "").unwrap();
    assert_eq!(listed.iter().map(|tip| tip.name.as_str()).collect::<Vec<_>>(), ["main", "security/auto-clean-main"]);
}

#[test]
fn an_origin_your_own_settings_shorten_is_listed_and_deleted_on_where_it_leads() {
    let isolated = Isolated::new("origin-branches-short-address").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean", "security/auto-clean-main"]);
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    make(&git, &repo, &["remote", "set-url", "origin", "here:origin"]);
    assert_eq!(origin_branches_starting(&git, &repo, "security/auto-clean"), None);
    let folder = origin.parent().unwrap().display().to_string();
    make(&git, &repo, &["config", "--global", &format!("url.ssh://example.invalid{folder}/.insteadOf"), "here:"]);
    assert_eq!(origin_branches_starting(&git, &repo, "security/auto-clean").map(|listed| listed.len()), Some(2));
    let tip = BranchTip { name: "security/auto-clean".to_string(), commit: make(&git, &origin, &["rev-parse", "main"]) };
    assert!(delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &tip));
    assert_eq!(make(&git, &origin, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "main\nsecurity/auto-clean-main");
}

#[test]
fn an_origin_your_settings_send_to_a_name_without_a_user_is_reached_there() {
    let isolated = Isolated::new("origin-branches-bare-name").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean"]);
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    make(&git, &repo, &["remote", "set-url", "origin", "https://example.invalid/origin"]);
    let folder = origin.parent().unwrap().display().to_string();
    for base in [format!("work-host:{folder}/"), format!("git+ssh://git@example.invalid{folder}/")] {
        make(&git, &repo, &["config", "--global", "--replace-all", &format!("url.{base}.insteadOf"), "https://example.invalid/"]);
        assert_eq!(origin_branches_starting(&git, &repo, "security/").map(|listed| listed.len()), Some(1), "{base}");
        make(&git, &repo, &["config", "--global", "--unset-all", &format!("url.{base}.insteadOf")]);
    }
    make(&git, &repo, &["remote", "set-url", "origin", &format!("work-host:{folder}/origin")]);
    assert_eq!(origin_branches_starting(&git, &repo, "security/"), None);
}

#[test]
fn an_origin_is_reached_where_git_itself_goes_when_a_second_rule_fits_the_address_it_stands_for() {
    let isolated = Isolated::new("origin-branches-two-rules").unwrap();
    let git = git_in(&isolated);
    let branches = ["security/auto-clean", "security/auto-clean-main"];
    let (origin, other) = (repo_with_branches(&isolated, &git, "first/origin", &branches), repo_with_branches(&isolated, &git, "second/origin", &branches[..1]));
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    make(&git, &origin, &["commit", "-q", "--allow-empty", "-m", "on the first"]);
    let [first, second] = [&origin, &other].map(|at| format!("ssh://example.invalid{}/", at.parent().unwrap().display()));
    for (base, rule, short) in [(&first, "insteadOf", "here:"), (&second, "insteadOf", first.as_str()), (&second, "pushInsteadOf", first.as_str())] {
        make(&git, &repo, &["config", "--global", &format!("url.{base}.{rule}"), short]);
    }
    make(&git, &repo, &["remote", "set-url", "origin", "here:origin"]);
    assert_eq!(origin_branches_starting(&git, &repo, "security/auto-clean").map(|listed| listed.len()), Some(2));
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main", None), OriginFetch::Fetched);
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/remotes/origin/main"]), make(&git, &origin, &["rev-parse", "main"]));
    let tip = BranchTip { name: "security/auto-clean".to_string(), commit: make(&git, &origin, &["rev-parse", "security/auto-clean"]) };
    assert!(delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &tip));
    let left = |at: &Path| make(&git, at, &["for-each-ref", "--format=%(refname:short)", "refs/heads/security"]);
    assert_eq!((left(&origin), left(&other)), ("security/auto-clean-main".to_string(), "security/auto-clean".to_string()));
}

#[test]
fn a_deletion_goes_to_the_address_the_origin_pushes_to() {
    let isolated = Isolated::new("origin-branches-push-address").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean"]);
    let pushed = repo_with_branches(&isolated, &git, "pushed", &["security/auto-clean"]);
    let repo = checkout_with_ssh_origin(&isolated, &git, &origin);
    make(&git, &repo, &["config", "remote.origin.pushurl", &format!("ssh://example.invalid{}", pushed.display())]);
    let tip = BranchTip { name: "security/auto-clean".to_string(), commit: make(&git, &pushed, &["rev-parse", "main"]) };
    assert!(delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &tip));
    assert_eq!(make(&git, &pushed, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "main");
    assert_eq!(make(&git, &origin, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "main\nsecurity/auto-clean");
}

#[test]
fn an_origin_git_may_not_be_pointed_at_is_neither_listed_nor_pushed_to() {
    let isolated = Isolated::new("origin-branches-refused").unwrap();
    let git = git_in(&isolated);
    let origin = repo_with_branches(&isolated, &git, "origin", &["security/auto-clean"]);
    let repo = repo_with_branches(&isolated, &git, "operator", &[]);
    make(&git, &repo, &["remote", "add", "origin", &origin.display().to_string()]);
    assert_eq!(origin_branches_starting(&git, &repo, "security/auto-clean"), None);
    let tip = BranchTip { name: "security/auto-clean".to_string(), commit: make(&git, &origin, &["rev-parse", "main"]) };
    assert!(!delete_origin_branch(&git, isolated.sandbox().scratch(), &repo, &tip));
    assert_eq!(make(&git, &origin, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "main\nsecurity/auto-clean");
}
