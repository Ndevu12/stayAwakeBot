//! Tests that a folder is put back on an earlier commit under its ordinary path and under the one the system resolves it to.

use std::fs;
use std::path::Path;

use saw_git::governed::in_progress::restore;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;

mod support;
#[path = "support/ordinary_paths.rs"]
mod ordinary_paths;

use ordinary_paths::{folder_in, git_in};

/// Put a folder back on its first commit, named by the path `named` gives for it.
fn put_back(name: &str, named: impl Fn(&Path) -> std::path::PathBuf) {
    let isolated = Isolated::new(name).unwrap();
    let git = git_in(&isolated);
    let repo = folder_in(&isolated, "repo");
    let make = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]);
    make(&["init", "-q", "-b", "main"]);
    make(&["config", "core.autocrlf", "false"]);
    let mut commits = Vec::new();
    for text in ["one\n", "two\n"] {
        fs::write(repo.join("a.txt"), text).unwrap();
        make(&["add", "-A"]);
        make(&["commit", "-q", "-m", text.trim()]);
        commits.push(make(&["rev-parse", "HEAD"]));
    }
    let scratch = Scratch::new(folder_in(&isolated, "tmp"), folder_in(&isolated, "reports"));
    assert_eq!(restore(&git, &scratch, &named(&repo), &commits[0]), Ok(()));
    assert_eq!(fs::read(repo.join("a.txt")).unwrap(), b"one\n");
    assert_eq!(make(&["rev-parse", "HEAD"]), commits[0]);
    assert_eq!(make(&["status", "--porcelain"]), "");
}

#[test]
fn a_folder_is_put_back_under_its_ordinary_path() {
    put_back("put-back-ordinary", |repo| repo.to_path_buf());
}

#[test]
fn a_folder_is_put_back_under_its_resolved_path() {
    put_back("put-back-resolved", |repo| fs::canonicalize(repo).unwrap());
}
