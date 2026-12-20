#![cfg(unix)]
//! Kept settings cover their own values, a submodule's programs, and settings taken from a file inside
//! a repository. A program they do not cover does not start, and the stand-in tells how to keep it.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::{Home, TOLD_HOW_TO_KEEP};
use support::{linked_asking_a_saw_program_as, run_in, script, variable, Output};

/// Make a repository holding a submodule `sub` whose settings run a program on status.
fn with_a_submodule(home: &Home) -> (PathBuf, PathBuf) {
    let source = home.repository("source");
    let repo = home.repository("repo");
    home.real(&repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &source.display().to_string(), "sub"]);
    home.real(&repo, &["commit", "-q", "-m", "sub"]);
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
    for args in [&["status", "--short"][..], &["diff", "--submodule=diff"][..]] {
        let done = home.standin(repo, args);
        assert_eq!(home.ran(), "", "git {args:?} started a submodule's program");
        assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
    }
}

#[test]
fn a_submodules_program_does_not_start_from_a_parent_that_starts_none() {
    let home = Home::new(Isolated::new("standin-reach-sub-plain").unwrap());
    let (repo, sub) = with_a_submodule(&home);
    sets_a_program_on_status(&home, &sub);
    status_starts_nothing(&home, &repo);
}

#[test]
fn a_submodules_program_added_after_keeping_the_parent_does_not_start_until_kept() {
    let home = Home::new(Isolated::new("standin-reach-sub-kept").unwrap());
    let (repo, sub) = with_a_submodule(&home);
    home.program(&repo.join(".git/hooks/pre-commit"), "parent-pre-commit");
    home.keep(&repo);
    sets_a_program_on_status(&home, &sub);
    status_starts_nothing(&home, &repo);
    home.keep(&repo);
    assert!(home.standin(&repo, &["status", "--short"]).success());
    assert!(home.ran().contains("submodule-fsmonitor"), "the kept submodule's program did not start");
}

#[test]
fn a_kept_setting_whose_value_changes_is_not_kept() {
    let home = Home::new(Isolated::new("standin-reach-value-changed").unwrap());
    let repo = home.repository("repo");
    let (kept, changed) = (home.dir.join("clean-kept.sh"), home.dir.join("clean-changed.sh"));
    home.filter(&kept, "clean-kept");
    home.filter(&changed, "clean-changed");
    fs::write(repo.join(".gitattributes"), "*.txt filter=x\n").unwrap();
    home.real(&repo, &["config", "filter.x.clean", &kept.display().to_string()]);
    home.keep(&repo);
    fs::write(repo.join("f.txt"), "one\n").unwrap();
    assert!(home.standin(&repo, &["add", "f.txt"]).success());
    assert_eq!(home.ran(), "clean-kept\n", "the kept filter did not run");
    home.real(&repo, &["config", "filter.x.clean", &changed.display().to_string()]);
    fs::write(repo.join("f.txt"), "two\n").unwrap();
    let done = home.standin(&repo, &["add", "f.txt"]);
    assert_eq!(home.ran(), "", "a filter whose setting changed after keeping ran");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP), "{}", done.said());
}

#[test]
fn settings_the_operators_file_takes_from_a_repository_are_kept_like_the_repositorys_own() {
    let home = Home::new(Isolated::new("standin-reach-included").unwrap());
    let dotfiles = home.repository("dotfiles");
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "included-fsmonitor");
    fs::write(dotfiles.join("gitconfig"), format!("[core]\n\tfsmonitor = {}\n\tuntrackedCache = false\n", program.display())).unwrap();
    let global = home.dir.join(".gitconfig");
    let operator = fs::read_to_string(&global).unwrap() + &format!("[include]\n\tpath = {}\n", dotfiles.join("gitconfig").display());
    fs::write(&global, operator).unwrap();
    let repo = home.repository("repo");
    home.ran();
    let checked = home.standin(&repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "a program a repository's file gave the operator's settings started");
    assert!(!checked.success() && checked.said().contains("makes git run files from this folder"), "{}", checked.said());
    let done = run_as_typed_when_saw_says_so(&home, &repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "a program a repository's file gave the operator's settings started");
    assert!(done.said().contains(TOLD_HOW_TO_KEEP) && done.said().contains("core.fsmonitor"), "{}", done.said());
    home.keep(&repo);
    assert!(run_as_typed_when_saw_says_so(&home, &repo, &["status", "--short"]).success());
    assert!(home.ran().contains("included-fsmonitor"), "the kept program did not start");
}

/// Run git through the stand-in that asks a scripted saw program which answers that the command runs
/// as typed, as saw answers a command it lets through.
fn run_as_typed_when_saw_says_so(home: &Home, folder: &Path, args: &[&str]) -> Output {
    let saw = home.dir.join("saw-letting-it-run");
    script(&saw, "#!/bin/sh\nprintf '%s\\n' '{\"passthrough\":true,\"reason\":\"lets it run\"}'\n");
    let mut variables = home.variables();
    variables.extend([variable("SAW_REAL_GIT", &home.git), variable("SAW_BIN", &saw), variable("SAW_GOVERN_HOLDING", home.dir.join("holding"))]);
    run_in(&linked_asking_a_saw_program_as(&home.sandbox, "git"), args, folder, &variables)
}
