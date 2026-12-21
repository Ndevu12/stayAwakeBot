//! Tests for discarding what `saw fix` left: the fix branches in a checkout and on its origin, and the
//! pull requests they head, against a GitHub stand-in on the loopback, each in a sandbox of its own.

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use saw_act::fix::{DiscardedBranches, OriginCopies, discard_fix_branches};
use saw_act::pull_request::close_fix_pull_requests;
use saw_git::{Folders, Git};
use loopback_github::{LoopbackGithub, Received};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fake-token-for-tests";
const SLUG: &str = "your-org/your-repo";

/// An origin whose fix branches come from a script, keeping each branch it was asked to delete.
struct ScriptedOrigin {
    listed: Option<Vec<String>>,
    refused: Vec<String>,
    asked: RefCell<Vec<String>>,
}

impl OriginCopies for ScriptedOrigin {
    fn listed(&self) -> Option<Vec<String>> {
        self.listed.clone()
    }

    fn deleted(&self, branch: &str) -> bool {
        self.asked.borrow_mut().push(branch.to_string());
        !self.refused.iter().any(|refused| refused == branch)
    }
}

fn origin(listed: Option<&[&str]>, refused: &[&str]) -> ScriptedOrigin {
    let owned = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
    ScriptedOrigin { listed: listed.map(owned), refused: owned(refused), asked: RefCell::new(Vec::new()) }
}

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn run(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

/// A repository on `main` with one commit, its origin named, and the branches given.
fn repository(isolated: &Isolated, git: &Git, branches: &[&str]) -> PathBuf {
    let repo = isolated.folder("project").unwrap();
    run(git, &repo, &["init", "-q", "-b", "main"]);
    for (key, value) in [("user.name", "T"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
        run(git, &repo, &["config", key, value]);
    }
    run(git, &repo, &["commit", "-q", "--allow-empty", "-m", "first"]);
    run(git, &repo, &["remote", "add", "origin", "https://github.com/your-org/your-repo.git"]);
    for branch in branches {
        run(git, &repo, &["branch", branch]);
    }
    repo
}

fn calls(received: &[Received]) -> Vec<String> {
    received.iter().map(|request| format!("{} {} {}", request.method, request.path, String::from_utf8_lossy(&request.body))).collect()
}

#[test]
fn the_local_fix_branches_and_every_copy_the_origin_lists_are_deleted() {
    let isolated = Isolated::new("discard-origin-copies").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean", "feature"]);
    let origin = origin(Some(&["security/auto-clean", "security/auto-clean-main"]), &["security/auto-clean-main"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin));
    assert_eq!(done, DiscardedBranches {
        deleted: vec!["local security/auto-clean".into(), "remote security/auto-clean".into()],
        failed: vec!["remote security/auto-clean-main".into()],
        origin_unchecked: false,
        never_pushed: false,
    });
    assert_eq!(*origin.asked.borrow(), ["security/auto-clean", "security/auto-clean-main"]);
    assert_eq!(run(&git, &repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads"]), "feature\nmain");
}

#[test]
fn an_origin_holding_no_copy_says_the_branch_was_never_pushed_and_one_that_cannot_answer_is_said() {
    let isolated = Isolated::new("discard-never-pushed").unwrap();
    let git = git_in(&isolated);
    let repo = repository(&isolated, &git, &["security/auto-clean"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin(Some(&[]), &[])));
    assert!(done.never_pushed && !done.origin_unchecked, "{done:?}");
    run(&git, &repo, &["branch", "security/auto-clean"]);
    let done = discard_fix_branches(&git, &repo, Some(&origin(None, &[])));
    assert!(done.origin_unchecked && !done.never_pushed, "{done:?}");
    assert_eq!(done.deleted, ["local security/auto-clean"]);
}

#[test]
fn each_open_pull_request_a_fix_branch_heads_is_closed_with_the_token() {
    let stand_in = LoopbackGithub::start(vec![
        (200, r#"[{"number": 3}]"#.into()),
        (200, r#"{"number": 3, "state": "closed"}"#.into()),
        (200, "[]".into()),
    ])
    .unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let heads = ["security/auto-clean".to_string(), "security/auto-clean-main".to_string()];
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&heads), Some(TOKEN)), "your-org/your-repo: closed PR #3");
    let received = stand_in.received();
    assert_eq!(calls(&received), [
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean ",
        r#"PATCH /repos/your-org/your-repo/pulls/3 {"state": "closed"}"#,
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean-main ",
    ]);
    assert!(received.iter().all(|request| request.headers.iter().any(|(name, value)| name.eq_ignore_ascii_case("Authorization") && value == "Bearer fake-token-for-tests")));
}

#[test]
fn a_pull_request_github_refuses_to_close_is_said_and_unlisted_branches_send_nothing() {
    let stand_in = LoopbackGithub::start(vec![(200, r#"[{"number": 4}]"#.into()), (403, r#"{"message": "Resource not accessible"}"#.into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let heads = ["security/auto-clean".to_string()];
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&heads), Some(TOKEN)), "your-org/your-repo: failed to close PR (network/SSL or token scope)");
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, None, Some(TOKEN)), "your-org/your-repo: FAILED to list remote branches");
    assert_eq!(close_fix_pull_requests(&fetch, SLUG, Some(&[]), Some(TOKEN)), "your-org/your-repo: no open 'security/auto-clean' PR");
    assert_eq!(stand_in.received().len(), 2);
}
