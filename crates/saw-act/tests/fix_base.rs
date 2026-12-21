//! Tests the base a fix is built on through the public interface, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::path::{Path, PathBuf};

use saw_act::fix::{default_branch, ref_exists};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn committed_repo(isolated: &Isolated, git: &Git, name: &str, branch: &str) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    run(git, &repo, &["init", "-q", "-b", branch]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    std::fs::write(repo.join("README.md"), "hello\n").unwrap();
    run(git, &repo, &["add", "-A"]);
    run(git, &repo, &["commit", "-q", "-m", "first"]);
    repo
}

#[test]
fn a_clone_builds_on_the_branch_its_origin_names() {
    let isolated = Isolated::new("fix-base-clone").unwrap();
    let git = git_in(&isolated);
    let origin = committed_repo(&isolated, &git, "origin", "trunk");
    let clone = isolated.folder("clone").unwrap();
    run(&git, &isolated.folder(".").unwrap(), &["clone", "-q", &origin.display().to_string(), &clone.display().to_string()]);
    assert_eq!(default_branch(&git, &clone), "trunk");
    assert!(ref_exists(&git, &clone, "origin/trunk"));
}

#[test]
fn a_repository_without_an_origin_builds_on_main() {
    let isolated = Isolated::new("fix-base-alone").unwrap();
    let git = git_in(&isolated);
    let repo = committed_repo(&isolated, &git, "repo", "work");
    assert_eq!(default_branch(&git, &repo), "main");
    assert!(ref_exists(&git, &repo, "work"));
    assert!(!ref_exists(&git, &repo, "develop"));
}
