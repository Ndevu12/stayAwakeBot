//! Tests for refreshing the origin's copy of one branch from a repository saw owns.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::remote::{GithubCloner, GithubToken, OriginFetch, fetch_origin_branch};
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
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main", None), OriginFetch::Fetched);
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/remotes/origin/main"]), remote_head);
    assert_eq!(make(&git, &repo, &["cat-file", "-t", &remote_head]), "commit");
    make(&git, &remote, &["commit", "-q", "--allow-empty", "-m", "more work"]);
    let moved_head = make(&git, &remote, &["rev-parse", "HEAD"]);
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main", None), OriginFetch::Fetched);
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
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &repo, "main", None), OriginFetch::NotFetched);
}

#[test]
fn a_shallow_clone_of_a_github_repository_fetches_its_branches_over_the_way_that_reaches_it() {
    let isolated = Isolated::new("fetch-origin-shallow").unwrap();
    let mut git = git_in(&isolated);
    let (remote, _) = repo_with_commit(&isolated, &git, "served/acme/app.git", "theirs");
    for message in ["second", "third"] {
        make(&git, &remote, &["commit", "-q", "--allow-empty", "-m", message]);
    }
    make(&git, &remote, &["branch", "release/2"]);
    let ssh = isolated.folder("bin").unwrap().join("ssh-stand-in");
    fs::write(&ssh, format!("#!/bin/sh\ncase \"$*\" in *over-https*) exit 1;; esac\nfor last; do :; done\neval \"set -- $last\"\nexec git \"${{1#git-}}\" \"{}/${{2#/}}\"\n", isolated.root().join("served").display())).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    git.inherited.insert("GIT_SSH_COMMAND".into(), ssh.into_os_string());
    make(&git, &remote, &["config", "--global", "url.ssh://over-https/.insteadOf", "https://github.com/"]);
    let clone = isolated.root().join("clone");
    make(&git, &remote, &["clone", "-q", "--depth", "2", "git@github.com:acme/app.git", &clone.display().to_string()]);
    let cloner = GithubCloner::new(&git, Some(GithubToken::new("fake".to_string())));
    let fetched = |branch: &str| {
        assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, branch, Some(&cloner)), OriginFetch::Fetched, "{branch}");
        assert_eq!(make(&git, &clone, &["rev-parse", &format!("refs/remotes/origin/{branch}^{{tree}}")]), make(&git, &remote, &["rev-parse", &format!("{branch}^{{tree}}")]));
    };
    fetched("main");
    fetched("release/2");
    make(&git, &remote, &["commit", "-q", "--allow-empty", "-m", "fourth"]);
    fetched("main");
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, "gone", Some(&cloner)), OriginFetch::NotFetched);
}

/// An SSH program that serves the repository at `remote`, whatever address but `refused` is asked for.
fn serving_ssh(isolated: &Isolated, remote: &Path) -> PathBuf {
    let ssh = isolated.folder("bin").unwrap().join("serving-ssh");
    fs::write(&ssh, format!("#!/bin/sh\ncase \"$*\" in *refused*) exit 1;; esac\nfor last; do :; done\neval \"set -- $last\"\nexec git \"${{1#git-}}\" \"{}\"\n", remote.display())).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    ssh
}

#[test]
fn an_origin_only_the_operators_own_ssh_reaches_is_fetched_with_it() {
    let isolated = Isolated::new("fetch-origin-own-ssh").unwrap();
    let mut git = git_in(&isolated);
    let (remote, head) = repo_with_commit(&isolated, &git, "served", "theirs");
    let (clone, _) = repo_with_commit(&isolated, &git, "clone", "ours");
    let refusing = isolated.folder("refusing").unwrap();
    fs::write(refusing.join("ssh"), "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(refusing.join("ssh"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(std::iter::once(refusing).chain(std::env::split_paths(&git.inherited[std::ffi::OsStr::new("PATH")]))).unwrap();
    git.inherited.insert("PATH".into(), path);
    make(&git, &clone, &["remote", "add", "origin", "git@github.com:acme/app.git"]);
    make(&git, &clone, &["config", "--global", "url.ssh://refused/.insteadOf", "https://github.com/"]);
    make(&git, &clone, &["config", "--global", "core.sshCommand", &serving_ssh(&isolated, &remote).display().to_string()]);
    let cloner = GithubCloner::new(&git, Some(GithubToken::new("fake".to_string())));
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, "main", Some(&cloner)), OriginFetch::Fetched);
    assert_eq!(make(&git, &clone, &["rev-parse", "refs/remotes/origin/main"]), head);
}

/// A clone whose origin is served from `remote` over SSH, with the origin's `main` fetched.
fn served_clone(isolated: &Isolated, git: &Git) -> (PathBuf, PathBuf) {
    let (remote, _) = repo_with_commit(isolated, git, "served", "theirs");
    let (clone, _) = repo_with_commit(isolated, git, "clone", "ours");
    make(git, &clone, &["config", "--global", "core.sshCommand", &serving_ssh(isolated, &remote).display().to_string()]);
    make(git, &clone, &["remote", "add", "origin", "ssh://example.invalid/app.git"]);
    (remote, clone)
}

#[test]
fn an_older_branch_in_the_way_of_a_new_one_is_told_from_a_failed_fetch() {
    let isolated = Isolated::new("fetch-origin-in-the-way").unwrap();
    let git = git_in(&isolated);
    let (remote, clone) = served_clone(&isolated, &git);
    make(&git, &remote, &["branch", "dev/old"]);
    let fetched = |branch: &str| fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, branch, None);
    assert_eq!(fetched("dev/old"), OriginFetch::Fetched);
    make(&git, &remote, &["branch", "-D", "dev/old"]);
    make(&git, &remote, &["branch", "dev"]);
    assert_eq!(fetched("dev"), OriginFetch::NotStored);
    make(&git, &clone, &["update-ref", "-d", "refs/remotes/origin/dev/old"]);
    assert_eq!(fetched("dev"), OriginFetch::Fetched);
}

#[test]
fn the_origins_branch_is_fetched_past_a_tag_and_a_local_branch_named_like_it() {
    let isolated = Isolated::new("fetch-origin-same-names").unwrap();
    let git = git_in(&isolated);
    let (remote, clone) = served_clone(&isolated, &git);
    make(&git, &remote, &["branch", "dev"]);
    make(&git, &remote, &["commit", "-q", "--allow-empty", "-m", "tagged"]);
    make(&git, &remote, &["tag", "dev"]);
    make(&git, &clone, &["update-ref", "refs/heads/refs/remotes/origin/dev", "HEAD"]);
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, "dev", None), OriginFetch::Fetched);
    let stored = make(&git, &clone, &["for-each-ref", "--format=%(objectname)", "refs/remotes/origin/dev"]);
    assert_eq!(stored, make(&git, &remote, &["rev-parse", "refs/heads/dev"]));
}

#[test]
fn a_branch_another_fetch_updated_meanwhile_counts_as_fetched() {
    let isolated = Isolated::new("fetch-origin-meanwhile").unwrap();
    let git = git_in(&isolated);
    let (remote, clone) = served_clone(&isolated, &git);
    let serving = isolated.root().join("bin/serving-ssh");
    let served = fs::read_to_string(&serving).unwrap();
    let meanwhile = format!("#!/bin/sh\n(unset GIT_DIR; GIT_ALLOW_PROTOCOL=file git -C \"{}\" fetch -q \"{}\" main:refs/remotes/origin/main) >/dev/null 2>&1\n", clone.display(), remote.display());
    fs::write(&serving, served.replacen("#!/bin/sh\n", &meanwhile, 1)).unwrap();
    assert_eq!(fetch_origin_branch(&git, isolated.sandbox().scratch(), &clone, "main", None), OriginFetch::Fetched);
    assert_eq!(make(&git, &clone, &["rev-parse", "refs/remotes/origin/main"]), make(&git, &remote, &["rev-parse", "main"]));
}
