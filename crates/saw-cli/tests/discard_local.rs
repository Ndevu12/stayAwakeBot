#![cfg(unix)]
//! `saw discard` on a local repository deletes the fix branches `saw fix` left, keeps one a checkout
//! has checked out and every other branch, and asks to be told what to discard.

mod support;

use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::{run_in, Output};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

fn discard(home: &Home, repo: &Path, args: &[&str]) -> Output {
    let target = repo.display().to_string();
    let argv: Vec<&str> = ["discard"].into_iter().chain(args.iter().copied()).chain([target.as_str()]).collect();
    run_in(Path::new(SAW), &argv, repo, &home.variables())
}

fn branches(home: &Home, repo: &Path) -> Vec<String> {
    let listed = run_in(&home.git, &["for-each-ref", "--format=%(refname:short)", "refs/heads"], repo, &home.variables());
    String::from_utf8_lossy(&listed.stdout).lines().map(str::to_string).collect()
}

fn repository_with_fix_branches(name: &str) -> (Home, PathBuf) {
    let home = Home::new(Isolated::new(name).unwrap());
    let repo = home.repository("project");
    for branch in ["security/auto-clean", "security/auto-clean-main", "feature"] {
        home.real(&repo, &["branch", branch]);
    }
    (home, repo)
}

#[test]
fn every_fix_branch_is_deleted_and_every_other_branch_kept() {
    let (home, repo) = repository_with_fix_branches("discard-every-fix-branch");
    let done = discard(&home, &repo, &["--branch"]);
    assert!(done.success(), "{}", done.said());
    assert!(done.said().contains(": discarded local security/auto-clean, local security/auto-clean-main\n"), "{}", done.said());
    assert!(done.said().ends_with("\nProcessed 1 repository.\n"), "{}", done.said());
    assert_eq!(branches(&home, &repo), ["feature", "main"]);
}

#[test]
fn a_checked_out_fix_branch_is_kept_with_the_work_on_it() {
    let (home, repo) = repository_with_fix_branches("discard-checked-out");
    home.real(&repo, &["switch", "-q", "security/auto-clean"]);
    std::fs::write(repo.join("notes.txt"), "my unsaved notes\n").unwrap();
    let done = discard(&home, &repo, &["--branch"]);
    assert!(done.success(), "{}", done.said());
    assert!(done.said().contains("FAILED to delete local security/auto-clean — is it checked out?; deleted local security/auto-clean-main"), "{}", done.said());
    assert_eq!(branches(&home, &repo), ["feature", "main", "security/auto-clean"]);
    assert_eq!(std::fs::read_to_string(repo.join("notes.txt")).unwrap(), "my unsaved notes\n");
}

#[test]
fn a_discard_that_names_neither_the_branch_nor_the_pull_request_touches_nothing() {
    let (home, repo) = repository_with_fix_branches("discard-nothing-named");
    let done = discard(&home, &repo, &[]);
    assert!(!done.success(), "{}", done.said());
    assert_eq!(done.said(), "Nothing to discard: pass --branch (delete the fix branch) and/or --pr (close the fix PR).\n");
    assert_eq!(branches(&home, &repo), ["feature", "main", "security/auto-clean", "security/auto-clean-main"]);
}

#[test]
fn a_repository_with_no_github_origin_has_no_pull_request_to_close() {
    let (home, repo) = repository_with_fix_branches("discard-no-origin");
    let done = discard(&home, &repo, &["--pr"]);
    assert!(done.success(), "{}", done.said());
    assert!(done.said().contains(": no GitHub origin — no PR to discard\n"), "{}", done.said());
    assert_eq!(branches(&home, &repo).len(), 4);
}
