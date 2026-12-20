#![cfg(unix)]
//! A repository whose `core.worktree` names another folder reaches the submodules of that folder. Their
//! programs start only once kept, from the repository and from inside that folder alike.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};
use support::variable;

/// Make a repository whose working tree lies in another folder, holding a submodule `sub` that runs a
/// program on status. Gives the repository's folder and its working tree.
fn with_a_tree_elsewhere(home: &Home) -> (PathBuf, PathBuf) {
    let source = home.repository("source");
    let (repo, tree) = (home.dir.join("repo"), home.dir.join("tree"));
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&tree).unwrap();
    home.real(&repo, &["init", "-q", "."]);
    home.real(&repo, &["config", "core.worktree", &tree.display().to_string()]);
    fs::write(tree.join("a"), "a\n").unwrap();
    home.real(&repo, &["add", "a"]);
    home.real(&repo, &["commit", "-q", "-m", "first"]);
    home.real(&tree, &["clone", "-q", &source.display().to_string(), "sub"]);
    home.real(&repo, &["add", "sub"]);
    home.real(&repo, &["commit", "-q", "-m", "sub"]);
    sets_a_program_on_status(home, &tree.join("sub"), "submodule-fsmonitor");
    (repo, tree)
}

fn sets_a_program_on_status(home: &Home, sub: &Path, said: &str) {
    let program = home.dir.join(format!("{said}.sh"));
    home.program(&program, said);
    home.real(sub, &["config", "core.fsmonitor", &program.display().to_string()]);
    home.real(sub, &["config", "core.untrackedCache", "false"]);
    fs::write(sub.join("new"), "y\n").unwrap();
}

fn starts_nothing(home: &Home, folder: &Path, args: &[&str], more: &[(std::ffi::OsString, std::ffi::OsString)]) {
    let done = home.standin_with(folder, args, more);
    assert_eq!(home.ran(), "", "git {args:?} started the submodule's program");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn its_program_does_not_start_from_a_repository_that_starts_none() {
    let home = Home::new(Isolated::new("standin-tree-elsewhere-plain").unwrap());
    let (repo, _) = with_a_tree_elsewhere(&home);
    starts_nothing(&home, &repo, &["status", "--short"], &[]);
}

#[test]
fn its_program_does_not_start_when_the_repository_is_guarded_or_changed_after_keeping() {
    let home = Home::new(Isolated::new("standin-tree-elsewhere-kept").unwrap());
    let (repo, tree) = with_a_tree_elsewhere(&home);
    home.program(&repo.join(".git/hooks/pre-commit"), "parent-pre-commit");
    starts_nothing(&home, &repo, &["status", "--short"], &[]);
    home.keep(&repo);
    sets_a_program_on_status(&home, &tree.join("sub"), "changed-fsmonitor");
    starts_nothing(&home, &repo, &["status", "--short"], &[]);
    home.keep(&repo);
    assert!(home.standin(&repo, &["status", "--short"]).success());
    assert!(home.ran().contains("changed-fsmonitor"), "the kept submodule's program did not start");
}

#[test]
fn its_program_does_not_start_from_inside_the_tree_that_names_the_repository() {
    let home = Home::new(Isolated::new("standin-tree-elsewhere-inside").unwrap());
    let (repo, tree) = with_a_tree_elsewhere(&home);
    home.program(&repo.join(".git/hooks/pre-commit"), "parent-pre-commit");
    home.keep(&repo);
    sets_a_program_on_status(&home, &tree.join("sub"), "changed-fsmonitor");
    let git_dir = repo.join(".git").display().to_string();
    starts_nothing(&home, &tree, &["--git-dir", &git_dir, "status", "--short"], &[]);
    starts_nothing(&home, &tree, &["status", "--short"], &[variable("GIT_DIR", &git_dir)]);
}
