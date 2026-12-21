//! Tests for the copies an older `saw fix` kept in a checkout, read through the public path.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod planner_folders;
    pub mod real_repositories;
}

use std::fs;

use saw_engine::examiner::checkout::kept_copies::{KeptCopy, proven};
use saw_git::Pass;
use saw_git::repository_queries::RepositoryQueries;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use support::planner_folders::git_for;
use support::real_repositories::{committed, git};

#[test]
fn a_kept_copy_of_an_earlier_committed_version_is_proven_and_the_fix_committed() {
    let isolated = Isolated::new("kept-copies").unwrap();
    let repo = isolated.folder("repo").unwrap();
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    committed(&isolated, &repo, &[("app.js", "one\n")], "first");
    committed(&isolated, &repo, &[("app.js", "two\n")], "second");
    fs::create_dir_all(repo.join(".saw/rollback")).unwrap();
    fs::write(repo.join(".saw/rollback/app.js"), "one\n").unwrap();
    fs::write(repo.join(".saw/rollback/never.js"), "never committed\n").unwrap();
    let git_runner = git_for(&isolated);
    let pass = Pass::default();
    let queries = RepositoryQueries::new(&git_runner, Some(&pass), &repo);

    let copies = proven(&queries, &repo);

    assert_eq!(copies, Some(vec![KeptCopy { path: SurrogateText::from(".saw/rollback/app.js"), fix_committed: true }]));
}
