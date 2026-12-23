#![cfg(unix)]
//! A push to a repository on this machine starts its own hooks only once the operator kept its
//! settings. A fetch or clone from one, and a push to one that starts none, run as typed.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

const RECEIVING_HOOKS: [&str; 2] = ["pre-receive", "post-update"];
const THIS_COMMAND_REACHES: &str = "this command reaches";
const NAME_THE_WHOLE_FOLDER: &str = "name its whole folder instead";

/// Give a bare repository's hooks that write their name to the log.
fn receiving_hooks(home: &Home, bare: &Path) {
    for hook in RECEIVING_HOOKS {
        home.program(&bare.join("hooks").join(hook), &format!("mirror-{hook}"));
    }
}

/// Make a bare repository beside the home's repositories, with its receiving hooks.
fn bare_with_hooks(home: &Home, name: &str) -> PathBuf {
    let bare = home.dir.join(name);
    home.real(&home.dir, &["init", "-q", "--bare", &bare.display().to_string()]);
    receiving_hooks(home, &bare);
    bare
}

/// Make a bare repository with one commit, its receiving hooks and a program it names for packing.
fn source_with_programs(home: &Home, name: &str) -> PathBuf {
    let bare = bare_with_hooks(home, name);
    let seed = home.repository(&format!("{name}-seed"));
    home.real(&seed, &["push", "-q", &bare.display().to_string(), "main"]);
    home.ran();
    let packing = home.dir.join("pack-objects-hook");
    home.program(&packing, "pack-objects-hook");
    home.real(&bare, &["config", "uploadpack.packObjectsHook", &packing.display().to_string()]);
    bare
}

fn runs_as_typed_and_starts_nothing(home: &Home, folder: &Path, args: &[&str]) {
    let checked = home.standin(folder, args);
    assert_eq!(home.ran(), "", "a program of a repository on this machine started: {}", checked.said());
    let done = home.standin_letting_it_run(folder, args);
    assert!(done.success(), "{}", done.said());
    assert_eq!(home.ran(), "", "a program of a repository on this machine started");
    assert!(!done.said().contains("saw:"), "{}", done.said());
}

/// Write a bare repository by hand inside a working tree, the way a project tracks one.
fn tracked_bare(home: &Home, repo: &Path) -> PathBuf {
    let bare = repo.join("vendor").join("mirror.git");
    for folder in ["objects/info", "refs/heads"] {
        fs::create_dir_all(bare.join(folder)).unwrap();
        fs::write(bare.join(folder).join(".keep"), "").unwrap();
    }
    fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(bare.join("config"), "[core]\n\trepositoryformatversion = 0\n\tbare = true\n").unwrap();
    receiving_hooks(home, &bare);
    bare
}

fn reached_without_its_hooks(home: &Home, folder: &Path, args: &[&str], told: &str) {
    let done = home.standin(folder, args);
    assert_eq!(home.ran(), "", "a hook of a repository on this machine that was never kept started");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP) && done.said().contains(told), "{}", done.said());
}

#[test]
fn a_bare_mirror_a_cloned_project_tracks_runs_no_hook_on_a_push() {
    let home = Home::new(Isolated::new("standin-here-vendored").unwrap());
    let upstream = home.repository("upstream");
    tracked_bare(&home, &upstream);
    home.real(&upstream, &["add", "-A"]);
    home.real(&upstream, &["commit", "-q", "-m", "ship the mirror"]);
    home.real(&home.dir, &["clone", "-q", "upstream", "clone"]);
    reached_without_its_hooks(&home, &home.dir.join("clone"), &["push", "-q", "vendor/mirror.git", "HEAD:refs/heads/main"], NAME_THE_WHOLE_FOLDER);
}

#[test]
fn a_plain_push_to_the_local_bare_repository_cloned_from_runs_none_of_its_hooks() {
    let home = Home::new(Isolated::new("standin-here-cloned").unwrap());
    let upstream = home.repository("upstream");
    home.real(&home.dir, &["clone", "-q", "--bare", &upstream.display().to_string(), "shared.git"]);
    receiving_hooks(&home, &home.dir.join("shared.git"));
    home.real(&home.dir, &["clone", "-q", "shared.git", "work"]);
    let work = home.dir.join("work");
    fs::write(work.join("a"), "changed\n").unwrap();
    home.real(&work, &["commit", "-q", "-a", "-m", "change"]);
    reached_without_its_hooks(&home, &work, &["push", "-q"], THIS_COMMAND_REACHES);
}

#[test]
fn keeping_the_repository_pushed_from_does_not_keep_the_one_pushed_to() {
    let home = Home::new(Isolated::new("standin-here-source-kept").unwrap());
    let destination = bare_with_hooks(&home, "destination.git");
    let source = home.repository("source");
    home.program(&source.join(".git/hooks/pre-push"), "kept-pre-push");
    home.keep(&source);
    let done = home.standin(&source, &["push", "-q", &destination.display().to_string(), "main:pushed"]);
    let ran = home.ran();
    assert!(!ran.contains("mirror-"), "the destination's hooks started: {ran}");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn a_fetch_from_a_repository_here_runs_as_typed_and_starts_nothing() {
    let home = Home::new(Isolated::new("standin-here-fetch").unwrap());
    let source = source_with_programs(&home, "source.git");
    let repo = home.repository("repo");
    runs_as_typed_and_starts_nothing(&home, &repo, &["fetch", "-q", &source.display().to_string()]);
}

#[test]
fn a_clone_from_a_repository_here_with_hooks_runs_as_typed_and_starts_nothing() {
    let home = Home::new(Isolated::new("standin-here-clone").unwrap());
    let source = source_with_programs(&home, "source.git");
    runs_as_typed_and_starts_nothing(&home, &home.dir, &["clone", "-q", "--no-local", &source.display().to_string(), "copy"]);
}

#[test]
fn a_push_to_a_local_bare_repository_with_no_hooks_runs_as_typed() {
    let home = Home::new(Isolated::new("standin-here-plain").unwrap());
    let destination = home.dir.join("plain.git");
    home.real(&home.dir, &["init", "-q", "--bare", &destination.display().to_string()]);
    let source = home.repository("source");
    let done = home.standin(&source, &["push", "-q", &destination.display().to_string(), "main"]);
    assert!(done.success(), "{}", done.said());
    assert!(!done.said().contains("saw:"), "{}", done.said());
}

#[test]
fn a_push_to_a_kept_repository_here_runs_its_kept_hooks() {
    let home = Home::new(Isolated::new("standin-here-kept").unwrap());
    let destination = bare_with_hooks(&home, "kept.git");
    home.keep(&destination);
    let source = home.repository("source");
    let done = home.standin(&source, &["push", "-q", &destination.display().to_string(), "main"]);
    assert!(done.success(), "{}", done.said());
    assert_eq!(home.ran(), "mirror-pre-receive\nmirror-post-update\n", "the kept hooks did not run");
}

#[test]
fn a_push_whose_settings_may_push_submodules_does_not_reach_a_repository_here() {
    let home = Home::new(Isolated::new("standin-here-recursion").unwrap());
    let destination = home.dir.join("plain.git");
    home.real(&home.dir, &["init", "-q", "--bare", &destination.display().to_string()]);
    let source = home.repository("source");
    home.real(&source, &["config", "push.recurseSubmodules", "on-demand"]);
    let done = home.standin(&source, &["push", "-q", &destination.display().to_string(), "main"]);
    assert!(!done.success(), "git reached a repository on this machine with submodules it may push to unread");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}
