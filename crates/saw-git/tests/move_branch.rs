//! Tests moving a branch only while it points where it was last seen, through the public interface, each in a sandbox of its own.

mod support;

use std::path::{Path, PathBuf};

use saw_git::working_tree::saved_branch::move_branch;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn two_commits(isolated: &Isolated, git: &Git) -> (PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    run(git, &repo, &["commit", "-q", "--allow-empty", "-m", "first"]);
    let first = run(git, &repo, &["rev-parse", "HEAD"]);
    run(git, &repo, &["commit", "-q", "--allow-empty", "-m", "second"]);
    let second = run(git, &repo, &["rev-parse", "HEAD"]);
    run(git, &repo, &["branch", "fix", &first]);
    (repo, first, second)
}

#[test]
fn a_branch_still_where_it_was_seen_moves() {
    let isolated = Isolated::new("move-branch-seen").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    assert!(move_branch(&git, &repo, "fix", &second, &first));
    assert_eq!(run(&git, &repo, &["rev-parse", "fix"]), second);
}

#[test]
fn a_branch_that_moved_underneath_is_left_where_it_is() {
    let isolated = Isolated::new("move-branch-moved").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    run(&git, &repo, &["branch", "-f", "fix", &second]);
    assert!(!move_branch(&git, &repo, "fix", &first, &first));
    assert_eq!(run(&git, &repo, &["rev-parse", "fix"]), second);
}
