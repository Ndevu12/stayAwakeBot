//! Tests for listing what a commit brings beside an earlier one: the files it adds or changes, not
//! the ones it deletes, and the merges it reaches that the earlier commit does not.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::changes_since::changes_since;
use saw_git::repository_queries::RepositoryQueries;
use saw_git::{Folders, Git};

mod support;
use saw_platform::sandbox::Isolated;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn new_repo(isolated: &Isolated, git: &Git) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    repo
}

fn commit(git: &Git, repo: &Path, files: &[(&str, Option<&str>)]) -> String {
    for (rel, text) in files {
        match text {
            Some(text) => {
                fs::create_dir_all(repo.join(rel).parent().unwrap()).unwrap();
                fs::write(repo.join(rel), text).unwrap();
            }
            None => fs::remove_file(repo.join(rel)).unwrap(),
        }
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", "work"]);
    make(git, repo, &["rev-parse", "HEAD"]).trim().to_string()
}

#[test]
fn a_later_commit_names_the_files_it_adds_or_changes_and_the_merges_since() {
    let isolated = Isolated::new("changes-since").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git);
    let first = commit(&git, &repo, &[("a.js", Some("1\n")), ("b.js", Some("2\n"))]);
    commit(&git, &repo, &[("a.js", Some("changed\n")), ("c.js", Some("3\n")), ("b.js", None)]);
    make(&git, &repo, &["checkout", "-q", "-b", "side"]);
    commit(&git, &repo, &[("lib/d.js", Some("4\n"))]);
    make(&git, &repo, &["checkout", "-q", "main"]);
    commit(&git, &repo, &[("e.js", Some("5\n"))]);
    make(&git, &repo, &["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    let head = make(&git, &repo, &["rev-parse", "HEAD"]).trim().to_string();
    let queries = RepositoryQueries::new(&git, None, &repo);
    let changes = changes_since(&queries, &first, &head).expect("git answers");
    let mut files: Vec<String> = changes.files.iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
    files.sort();
    assert_eq!(files, ["a.js", "c.js", "e.js", "lib/d.js"]);
    assert_eq!(changes.merges, [head.clone()]);
    let none = changes_since(&queries, &head, &head).expect("git answers");
    assert!(none.files.is_empty() && none.merges.is_empty());
    assert_eq!(changes_since(&queries, &"0".repeat(40), &head), None);
}
