//! Tests the git core of amending history: a commit rebuilt keeping its author and message, what it
//! refuses to rebuild, a branch moved with its checkout, and the settings a signing call takes.

use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_git::calls::{CAT_FILE_COMMIT, COMMIT_TREE_UNSIGNED, REV_PARSE_REVISION};
use saw_git::write::amend::{KeptWork, point_branch_at, rewrite_commit};
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::{Folders, Git, GitError, Request};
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

/// Make a repository with two commits on `main`, giving it and the two ids.
fn two_commits(isolated: &Isolated, git: &Git) -> (std::path::PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    must(git, &repo, &["init", "-q", "-b", "main"]);
    must(git, &repo, &["config", "user.name", "Ada"]);
    must(git, &repo, &["config", "user.email", "ada@example.test"]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    must(git, &repo, &["add", "a.txt"]);
    must(git, &repo, &["commit", "-qm", "first"]);
    let first = must(git, &repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("a.txt"), "two\n").unwrap();
    must(git, &repo, &["commit", "-qam", "second\n\nwith a body"]);
    (repo.clone(), first, must(git, &repo, &["rev-parse", "HEAD"]))
}

fn raw_commit(git: &Git, repo: &Path, commit: &str) -> String {
    String::from_utf8_lossy(&git.run(&Request::new(Some(repo), CAT_FILE_COMMIT.with(&[commit]))).unwrap().stdout).into_owned()
}

#[test]
fn a_rebuilt_commit_keeps_its_author_and_message_under_the_operator_as_committer() {
    let isolated = Isolated::new("amend-rebuilt-commit").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &second, &tree, std::slice::from_ref(&first), &RewriteSigning::default(), Some(("Operator", "op@example.test"))).unwrap();
    let raw = raw_commit(&git, &repo, &rebuilt);
    assert!(raw.starts_with(&format!("tree {tree}\nparent {first}\nauthor Ada <ada@example.test> ")), "{raw}");
    assert!(raw.contains("\ncommitter Operator <op@example.test> "), "{raw}");
    assert!(raw.ends_with("\n\nsecond\n\nwith a body\n"), "{raw}");
}

#[test]
fn a_commit_recording_an_encoding_is_not_rebuilt() {
    let isolated = Isolated::new("amend-encoding-refused").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    must(&git, &repo, &["-c", "i18n.commitEncoding=ISO-8859-1", "commit", "-q", "--allow-empty", "-m", "encoded"]);
    let encoded = must(&git, &repo, &["rev-parse", "HEAD"]);
    let refused = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &encoded, &first, &[], &RewriteSigning::default(), None).unwrap_err();
    assert_eq!((refused.kind, refused.reason.as_str()), ("headers", "this commit records encoding, which a replacement cannot carry"));
}

#[test]
fn a_checked_out_branch_moves_with_its_files_and_refuses_while_they_hold_work() {
    let isolated = Isolated::new("amend-branch-moves").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    let scratch = isolated.sandbox().scratch();
    fs::write(repo.join("a.txt"), "mine\n").unwrap();
    assert_eq!(point_branch_at(&git, scratch, &repo, "main", &first, &second, KeptWork::default()), Ok(false));
    must(&git, &repo, &["checkout", "--", "a.txt"]);
    assert_eq!(point_branch_at(&git, scratch, &repo, "main", &first, &second, KeptWork::default()), Ok(true));
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "one\n");
    assert_eq!(String::from_utf8_lossy(&git.run(&Request::new(Some(&repo), REV_PARSE_REVISION.with(&["main"]))).unwrap().stdout).trim(), first);
    assert_eq!(must(&git, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn a_signing_call_takes_only_signing_settings_and_no_other_call_takes_any() {
    let isolated = Isolated::new("amend-signing-settings").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let message = isolated.file("message", b"m\n").unwrap();
    let mut request = Request::new(Some(&repo), COMMIT_TREE_UNSIGNED.with(&[message.to_str().unwrap(), &first]));
    request.commit_signing = vec!["-c".into(), "core.hooksPath=/elsewhere".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(why)) if why.ends_with("a setting given to sign the commit is not a signing setting")));
    let mut request = Request::new(Some(&repo), CAT_FILE_COMMIT.with(&[&first]));
    request.commit_signing = vec!["-c".into(), "commit.gpgsign=false".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(why)) if why.ends_with("the call signs no commit")));
}
