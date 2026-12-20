#![cfg(unix)]
//! Settings a linked worktree applies for itself are part of what a command reaches: `git worktree
//! remove` starts none of its programs unless they were kept.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

/// Add a linked worktree on a new branch beside a repository, with per-worktree settings turned on.
fn linked_worktree(home: &Home, repo: &Path, name: &str) -> PathBuf {
    let linked = home.dir.join(name);
    home.real(repo, &["config", "extensions.worktreeConfig", "true"]);
    home.real(repo, &["worktree", "add", "-q", &linked.display().to_string(), "-b", name]);
    linked
}

fn a_status_program(home: &Home) -> String {
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "worktree-fsmonitor");
    program.display().to_string()
}

fn removing_starts_nothing(home: &Home, repo: &Path, linked: &Path) {
    let done = home.standin(repo, &["worktree", "remove", &linked.display().to_string()]);
    assert_eq!(home.ran(), "", "git worktree remove started the linked worktree's program");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn a_linked_worktrees_own_program_does_not_start_from_a_main_worktree_that_starts_none() {
    let home = Home::new(Isolated::new("standin-linked-plain").unwrap());
    let repo = home.repository("repo");
    let linked = linked_worktree(&home, &repo, "linked");
    home.real(&linked, &["config", "--worktree", "core.fsmonitor", &a_status_program(&home)]);
    removing_starts_nothing(&home, &repo, &linked);
}

#[test]
fn a_linked_worktrees_own_program_set_after_keeping_does_not_start() {
    let home = Home::new(Isolated::new("standin-linked-kept").unwrap());
    let repo = home.repository("repo");
    home.program(&repo.join(".git/hooks/pre-commit"), "kept-pre-commit");
    let linked = linked_worktree(&home, &repo, "linked");
    home.keep(&repo);
    home.commit(&repo);
    assert_eq!(home.ran(), "kept-pre-commit\n", "the kept hook did not run");
    home.real(&linked, &["config", "--worktree", "core.fsmonitor", &a_status_program(&home)]);
    removing_starts_nothing(&home, &repo, &linked);
}

#[test]
fn a_shared_setting_only_a_linked_worktrees_branch_takes_does_not_start_after_keeping() {
    let home = Home::new(Isolated::new("standin-linked-onbranch").unwrap());
    let repo = home.repository("repo");
    home.program(&repo.join(".git/hooks/pre-commit"), "kept-pre-commit");
    let linked = home.dir.join("evil");
    home.real(&repo, &["worktree", "add", "-q", &linked.display().to_string(), "-b", "evil"]);
    home.keep(&repo);
    home.commit(&repo);
    assert_eq!(home.ran(), "kept-pre-commit\n", "the kept hook did not run");
    let program = a_status_program(&home);
    fs::write(repo.join(".git/evil.inc"), format!("[core]\n\tfsmonitor = {program}\n\tuntrackedCache = false\n")).unwrap();
    let config = repo.join(".git/config");
    fs::write(&config, fs::read_to_string(&config).unwrap() + "[includeIf \"onbranch:evil\"]\n\tpath = evil.inc\n").unwrap();
    removing_starts_nothing(&home, &repo, &linked);
}
