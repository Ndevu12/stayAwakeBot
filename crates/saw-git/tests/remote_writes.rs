//! Tests for refreshing remote-tracking refs, pushing over a lease or beside a branch, and reading a
//! remote's branches and tags, against bare repositories an ssh stand-in reaches.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_git::remote::{GithubCloner, Transport, branch_patch, fetch_refs, force_update_head, origin_pushes_over_ssh, publish_head, remote_head, remote_tags_at};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

/// The twin's git, with ssh run by a stand-in that serves the bare repositories under `remotes`.
fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let stand_in = isolated.folder("bin").unwrap().join("ssh-stand-in");
    let remotes = isolated.folder("remotes").unwrap();
    fs::write(&stand_in, format!("#!/bin/sh\nfor last; do :; done\ncd '{}' || exit 1\nexec sh -c \"$last\"\n", remotes.display())).unwrap();
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).unwrap();
    let mut env: BTreeMap<OsString, OsString> = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_SSH_COMMAND".into(), stand_in.into_os_string());
    Git::new(folders, env)
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

/// An operator repository with two commits on main and its GitHub repository `owner/name` holding main.
fn repos(isolated: &Isolated, git: &Git) -> (PathBuf, PathBuf, Vec<String>) {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    let mut ids = Vec::new();
    for name in ["one", "two"] {
        fs::write(repo.join("file.txt"), name).unwrap();
        make(git, &repo, &["add", "-A"]);
        make(git, &repo, &["commit", "-q", "-m", name]);
        ids.push(make(git, &repo, &["rev-parse", "HEAD"]));
    }
    let bare = isolated.folder("remotes/owner").unwrap().join("name.git");
    make(git, &repo, &["init", "-q", "--bare", "-b", "main", &bare.display().to_string()]);
    make(git, &repo, &["push", "-q", &bare.display().to_string(), "main"]);
    make(git, &repo, &["remote", "add", "origin", &format!("ssh://example.invalid{}", bare.display())]);
    (repo, bare, ids)
}

#[test]
fn every_branch_of_the_origin_is_fetched_and_one_it_dropped_is_pruned() {
    let isolated = Isolated::new("fetch-refs").unwrap();
    let git = git_in(&isolated);
    let (repo, bare, ids) = repos(&isolated, &git);
    make(&git, &bare, &["branch", "fresh", &ids[0]]);
    make(&git, &repo, &["update-ref", "refs/remotes/origin/gone", &ids[0]]);
    let cloner = GithubCloner::new(&git, None).over(&[Transport::Ssh]);
    fetch_refs(&git, isolated.sandbox().scratch(), &cloner, &repo, None).unwrap();
    assert_eq!(make(&git, &repo, &["for-each-ref", "--format=%(refname) %(objectname)", "refs/remotes"]), format!("refs/remotes/origin/fresh {}\nrefs/remotes/origin/main {}", ids[0], ids[1]));
}

#[test]
fn the_origin_s_address_is_fetched_as_written_with_the_repository_s_rewrites_left_unapplied() {
    let isolated = Isolated::new("fetch-raw-origin").unwrap();
    let git = git_in(&isolated);
    let (repo, _, ids) = repos(&isolated, &git);
    make(&git, &repo, &["config", "url.ssh://example.invalid/nowhere/.insteadOf", "ssh://example.invalid/"]);
    let cloner = GithubCloner::new(&git, None).over(&[Transport::Ssh]);
    fetch_refs(&git, isolated.sandbox().scratch(), &cloner, &repo, None).unwrap();
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/remotes/origin/main"]), ids[1]);
}

#[test]
fn a_force_update_moves_the_branch_only_while_it_is_still_at_the_lease() {
    let isolated = Isolated::new("force-update").unwrap();
    let git = git_in(&isolated);
    let scratch = isolated.sandbox().scratch();
    let (repo, bare, ids) = repos(&isolated, &git);
    make(&git, &repo, &["reset", "-q", "--hard", &ids[0]]);
    let cloner = GithubCloner::new(&git, None).over(&[Transport::Ssh]);
    let refused = force_update_head(&git, scratch, &cloner, &repo, "owner/name", "main", &ids[0]).unwrap_err();
    assert!(refused.contains("stale info"), "{refused}");
    force_update_head(&git, scratch, &cloner, &repo, "owner/name", "main", &ids[1]).unwrap();
    assert_eq!(make(&git, &bare, &["rev-parse", "main"]), ids[0]);
    assert_eq!(force_update_head(&git, scratch, &cloner, &repo, "owner/name", "main", "").unwrap_err(), "remote branch could not be read");
}

#[test]
fn a_branch_is_published_under_a_new_name_and_never_over_one() {
    let isolated = Isolated::new("publish-head").unwrap();
    let git = git_in(&isolated);
    let scratch = isolated.sandbox().scratch();
    let (repo, bare, ids) = repos(&isolated, &git);
    make(&git, &repo, &["branch", "older", &ids[0]]);
    let cloner = GithubCloner::new(&git, None).over(&[Transport::Ssh]);
    publish_head(&git, scratch, &cloner, &repo, "owner/name", "older", Some("saw/clean")).unwrap();
    assert_eq!(make(&git, &bare, &["rev-parse", "saw/clean"]), ids[0]);
    assert!(publish_head(&git, scratch, &cloner, &repo, "owner/name", "older", Some("main")).is_err());
    assert_eq!(publish_head(&git, scratch, &cloner, &repo, "owner/name", "nowhere", None).unwrap_err(), "no local branch 'nowhere' to push");
}

#[test]
fn the_remote_s_branch_and_tags_are_read_from_the_remote() {
    let isolated = Isolated::new("remote-reads").unwrap();
    let git = git_in(&isolated);
    let (_, bare, ids) = repos(&isolated, &git);
    make(&git, &bare, &["tag", "light", &ids[0]]);
    make(&git, &bare, &["tag", "-a", "-m", "annotated", "annotated", &ids[0]]);
    let cloner = GithubCloner::new(&git, None).over(&[Transport::Ssh]);
    assert_eq!(remote_head(&cloner, "owner/name", "main"), Some(Some(ids[1].clone())));
    assert_eq!(remote_head(&cloner, "owner/name", "nowhere"), Some(None));
    assert_eq!(remote_head(&cloner, "owner/missing", "main"), None);
    assert_eq!(remote_tags_at(&cloner, "owner/name", &[ids[0].clone()]), Some(vec!["annotated".to_string(), "light".to_string()]));
}

#[test]
fn a_branch_made_here_is_written_to_a_patch_and_pushed_over_ssh_where_https_is_refused() {
    for (https_reaches, name) in [("", "push-over-https"), ("nowhere/", "push-over-ssh")] {
        let isolated = Isolated::new(name).unwrap();
        let mut git = git_in(&isolated);
        let (repo, bare, _) = repos(&isolated, &git);
        let over_https = format!("ssh://example.invalid{}/{https_reaches}", isolated.folder("remotes").unwrap().display());
        let settings = isolated.folder("operator").unwrap().join("gitconfig");
        fs::write(&settings, format!("[url \"{over_https}\"]\n\tinsteadOf = https://github.com/\n\tinsteadOf = https://x-access-token@github.com/\n")).unwrap();
        git.inherited.insert("GIT_CONFIG_GLOBAL".into(), settings.into_os_string());
        make(&git, &repo, &["checkout", "-q", "-b", "fix"]);
        fs::write(repo.join("fixed.txt"), "fixed\n").unwrap();
        make(&git, &repo, &["add", "-A"]);
        make(&git, &repo, &["commit", "-q", "-m", "the fix"]);
        let scratch = isolated.sandbox().scratch();
        let patch = branch_patch(&git, scratch, &repo, "fix").expect("a patch");
        assert!(patch.contains("Subject: [PATCH] the fix") && patch.contains("+fixed"), "{patch}");
        let github = GithubCloner::new(&git, None);
        assert_eq!(publish_head(&git, scratch, &github, &repo, "owner/name", "fix", None), Ok(()), "{name}");
        assert_eq!(make(&git, &bare, &["rev-parse", "fix"]), make(&git, &repo, &["rev-parse", "fix"]), "{name}");
        let expected = if https_reaches.is_empty() { Transport::Https } else { Transport::Ssh };
        assert_eq!(github.order("owner/name").first(), Some(&expected), "{name}");
    }
}

#[test]
fn a_refusal_over_https_is_given_when_ssh_never_reaches_the_repository() {
    let isolated = Isolated::new("push-refused-over-https").unwrap();
    let mut git = git_in(&isolated);
    let (repo, bare, ids) = repos(&isolated, &git);
    make(&git, &bare, &["branch", "fix", &ids[1]]);
    make(&git, &repo, &["branch", "fix", &ids[0]]);
    let stand_in = isolated.folder("bin").unwrap().join("ssh-stand-in");
    let serves = fs::read_to_string(&stand_in).unwrap();
    let no_key = "case \"$*\" in *github.com*) echo 'git@github.com: Permission denied (publickey).' >&2; exit 255;; esac\n";
    fs::write(&stand_in, serves.replacen("#!/bin/sh\n", &format!("#!/bin/sh\n{no_key}"), 1)).unwrap();
    let settings = isolated.folder("operator").unwrap().join("gitconfig");
    fs::write(&settings, format!("[url \"ssh://example.invalid{}/\"]\n\tinsteadOf = https://github.com/\n", isolated.folder("remotes").unwrap().display())).unwrap();
    git.inherited.insert("GIT_CONFIG_GLOBAL".into(), settings.into_os_string());
    let said = publish_head(&git, isolated.sandbox().scratch(), &GithubCloner::new(&git, None), &repo, "owner/name", "fix", None).unwrap_err();
    assert!(said.contains("[rejected]") && !said.contains("publickey"), "{said}");
    assert_eq!(make(&git, &bare, &["rev-parse", "fix"]), ids[1]);
}

#[test]
fn an_origin_pushes_over_ssh_by_the_address_its_settings_name() {
    let isolated = Isolated::new("origin-over-ssh").unwrap();
    let git = git_in(&isolated);
    let repo = isolated.folder("repo").unwrap();
    make(&git, &repo, &["init", "-q", "-b", "main"]);
    assert!(!origin_pushes_over_ssh(&git, &repo));
    for (url, over_ssh) in [("git@github.com:acme/app.git", true), ("ssh://git@github.com/acme/app.git", true), ("https://github.com/acme/app.git", false)] {
        make(&git, &repo, &["config", "remote.origin.url", url]);
        assert_eq!(origin_pushes_over_ssh(&git, &repo), over_ssh, "{url}");
    }
    make(&git, &repo, &["config", "remote.origin.pushurl", "git@github.com:acme/app.git"]);
    assert!(origin_pushes_over_ssh(&git, &repo));
}
