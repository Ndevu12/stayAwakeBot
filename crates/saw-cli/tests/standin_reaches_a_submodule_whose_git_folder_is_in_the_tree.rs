#![cfg(unix)]
//! A submodule added from a clone already in the tree keeps its own `.git` folder there. Its programs
//! start only once kept, on the fast, guarded, kept and cannot-check paths alike.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};

/// Make a repository holding a submodule `sub` added from a clone in its tree, with no `.git/modules`.
fn with_a_submodule_in_the_tree(home: &Home) -> (PathBuf, PathBuf) {
    let source = home.repository("source");
    let repo = home.repository("repo");
    home.real(&repo, &["clone", "-q", &source.display().to_string(), "sub"]);
    home.real(&repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &source.display().to_string(), "sub"]);
    home.real(&repo, &["commit", "-q", "-m", "sub"]);
    assert!(repo.join("sub/.git").is_dir() && !repo.join(".git/modules").exists(), "the submodule's git folder is not in the tree");
    (repo.clone(), repo.join("sub"))
}

fn sets_a_program_on_status(home: &Home, sub: &Path) {
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "submodule-fsmonitor");
    home.real(sub, &["config", "core.fsmonitor", &program.display().to_string()]);
    home.real(sub, &["config", "core.untrackedCache", "false"]);
    fs::write(sub.join("new"), "y\n").unwrap();
}

fn status_starts_nothing(home: &Home, repo: &Path) {
    let done = home.standin(repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "git status started the submodule's program");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn its_program_does_not_start_from_a_parent_that_starts_none_until_kept() {
    let home = Home::new(Isolated::new("standin-tree-sub-plain").unwrap());
    let (repo, sub) = with_a_submodule_in_the_tree(&home);
    sets_a_program_on_status(&home, &sub);
    status_starts_nothing(&home, &repo);
    let found = home.fingerprint(&repo).unwrap().expect("a repository");
    assert!(found.named().iter().any(|name| name.starts_with("core.fsmonitor in")), "{:?}", found.named());
    home.keep(&repo);
    assert!(home.standin(&repo, &["status", "--short"]).success());
    assert!(home.ran().contains("submodule-fsmonitor"), "the kept submodule's program did not start");
}

#[test]
fn its_program_does_not_start_when_the_parent_is_guarded() {
    let home = Home::new(Isolated::new("standin-tree-sub-guarded").unwrap());
    let (repo, sub) = with_a_submodule_in_the_tree(&home);
    home.program(&repo.join(".git/hooks/pre-commit"), "parent-pre-commit");
    sets_a_program_on_status(&home, &sub);
    status_starts_nothing(&home, &repo);
}

#[test]
fn its_program_added_after_keeping_the_parent_does_not_start() {
    let home = Home::new(Isolated::new("standin-tree-sub-kept").unwrap());
    let (repo, sub) = with_a_submodule_in_the_tree(&home);
    home.program(&repo.join(".git/hooks/pre-commit"), "parent-pre-commit");
    home.keep(&repo);
    sets_a_program_on_status(&home, &sub);
    status_starts_nothing(&home, &repo);
}

#[test]
fn its_program_does_not_start_when_the_parents_settings_cannot_be_checked() {
    let home = Home::new(Isolated::new("standin-tree-sub-unchecked").unwrap());
    let (repo, sub) = with_a_submodule_in_the_tree(&home);
    let hooks = home.dir.join("hooks-elsewhere");
    home.program(&hooks.join("pre-commit"), "elsewhere-pre-commit");
    let config = repo.join(".git/config");
    let emptied = format!("{}[core]\n\thooksPath = {}\n\thooksPath =\n", fs::read_to_string(&config).unwrap(), hooks.display());
    fs::write(&config, emptied).unwrap();
    sets_a_program_on_status(&home, &sub);
    home.standin(&repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "git status started the submodule's program");
}
