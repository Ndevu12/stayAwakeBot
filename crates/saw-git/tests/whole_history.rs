//! Tests what an amend checks of a repository's own refs: its whole history, branches that name a
//! commit it holds, and the local tags at a commit.

use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_git::history_tips::whole_history::{holds_its_history, local_tags_at, unreadable_branch_refs};
use saw_git::own_view::OwnView;
use saw_git::{Folders, Git};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::Isolated;

fn sandboxed_git(isolated: &Isolated) -> Git {
    let mut env = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, env)
}

fn must(git: &Git, folder: &Path, args: &[&str]) -> String {
    let invocation = Invocation {
        program: saw_git::real_git(&git.inherited).expect("git is on PATH"),
        args: args.iter().map(|arg| arg.to_string()).collect(),
        env: git.inherited.clone(),
        cwd: Some(folder.to_path_buf()),
        timeout: Duration::from_secs(60),
        ..Invocation::default()
    };
    let done = programs::run(&invocation).expect("git ran");
    assert!(done.succeeded(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

/// Make a repository with one commit on `main`, giving it and the commit.
fn one_commit(isolated: &Isolated, git: &Git) -> (std::path::PathBuf, String) {
    let repo = isolated.folder("repo").unwrap();
    must(git, &repo, &["init", "-q", "-b", "main"]);
    must(git, &repo, &["config", "user.name", "Ada"]);
    must(git, &repo, &["config", "user.email", "ada@example.test"]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    must(git, &repo, &["add", "a.txt"]);
    must(git, &repo, &["commit", "-qm", "first"]);
    let commit = must(git, &repo, &["rev-parse", "HEAD"]);
    (repo, commit)
}

#[test]
fn a_whole_repository_holds_its_history_and_a_promisor_one_does_not() {
    let isolated = Isolated::new("whole-history-promisor").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, _) = one_commit(&isolated, &git);
    assert!(holds_its_history(&OwnView::new(&git, None, &repo)));
    must(&git, &repo, &["config", "extensions.partialclone", "origin"]);
    assert!(!holds_its_history(&OwnView::new(&git, None, &repo)));
}

#[test]
fn a_branch_naming_a_blob_is_named_and_commits_are_not() {
    let isolated = Isolated::new("whole-history-branch-blob").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, _) = one_commit(&isolated, &git);
    let view = OwnView::new(&git, None, &repo);
    assert_eq!(unreadable_branch_refs(&view), Some(Vec::new()));
    let blob = must(&git, &repo, &["rev-parse", "HEAD:a.txt"]);
    fs::write(repo.join(".git/refs/heads/odd"), format!("{blob}\n")).unwrap();
    assert_eq!(unreadable_branch_refs(&view), Some(vec!["refs/heads/odd".to_string()]));
}

#[test]
fn local_tags_at_a_commit_are_listed_once_each() {
    let isolated = Isolated::new("whole-history-tags").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, commit) = one_commit(&isolated, &git);
    must(&git, &repo, &["tag", "v1"]);
    must(&git, &repo, &["tag", "-a", "-m", "release", "v2"]);
    let view = OwnView::new(&git, None, &repo);
    assert_eq!(local_tags_at(&view, &[commit.clone(), commit]), vec!["v1".to_string(), "v2".to_string()]);
    assert!(local_tags_at(&view, &["0".repeat(40)]).is_empty());
}
