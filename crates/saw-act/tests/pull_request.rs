//! Tests for sending a fix as one rolling pull request, against a GitHub stand-in on the loopback.

#[path = "../../saw-platform/tests/support/loopback_github.rs"]
mod loopback_github;

use std::cell::RefCell;
use std::time::Duration;

use saw_act::pull_request::{BranchPublisher, IssueRequest, ProposedChange, Submission, classify_push_stderr, file_dedup_issue, reconcile_partial_label, submit_change_pr};
use saw_model::fix_report::submit_result::SubmitKind;
use loopback_github::{LoopbackGithub, Received};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fake-token-for-tests";

/// Answers each push from a script, keeping the repositories pushed to.
struct ScriptedPublisher {
    pushes: RefCell<Vec<Result<(), String>>>,
    pushed_to: RefCell<Vec<String>>,
}

impl ScriptedPublisher {
    fn new(pushes: Vec<Result<(), String>>) -> ScriptedPublisher {
        ScriptedPublisher { pushes: RefCell::new(pushes), pushed_to: RefCell::new(Vec::new()) }
    }
}

impl BranchPublisher for ScriptedPublisher {
    fn push(&self, slug: &str, _branch: &str) -> Result<(), String> {
        self.pushed_to.borrow_mut().push(slug.to_string());
        self.pushes.borrow_mut().remove(0)
    }

    fn patch(&self, _branch: &str) -> Option<String> {
        Some("From 0123 Mon Sep 17 00:00:00 2001\n".into())
    }

    fn pause(&self, _wait: Duration) {}
}

fn issue() -> IssueRequest {
    IssueRequest { title: "security: manual review".into(), body: "findings".into(), label: "stayawake-security".into() }
}

fn change<'a>(issue: &'a IssueRequest) -> ProposedChange<'a> {
    ProposedChange { slug: "your-org/your-repo", base: "main", branch: "security/auto-clean", title: "security: auto-remediate worm indicators", body: "the body", issue: Some(issue) }
}

fn calls(received: &[Received]) -> Vec<String> {
    received.iter().map(|request| format!("{} {}", request.method, request.path)).collect()
}

fn header<'a>(request: &'a Received, name: &str) -> Option<&'a str> {
    request.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}

#[test]
fn a_pushed_branch_opens_one_pull_request_with_the_token_and_takes_the_partial_label_off() {
    let sandbox = Isolated::new("pull-request-opened").unwrap();
    let stand_in = LoopbackGithub::start(vec![(200, "[]".into()), (201, r#"{"number": 7, "html_url": "https://github.com/your-org/your-repo/pull/7"}"#.into()), (200, "[]".into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let publisher = ScriptedPublisher::new(vec![Ok(())]);
    let patches = sandbox.root().join("patches");
    let submission = Submission { fetch: &fetch, publisher: &publisher, token: Some(TOKEN), patches_dir: &patches };
    let wanted = issue();
    let result = submit_change_pr(&submission, &change(&wanted));
    assert_eq!((result.kind, result.number, result.updated), (SubmitKind::PullRequest, Some(7), false));
    reconcile_partial_label(&fetch, "your-org", "your-repo", 7, false, Some(TOKEN));
    let received = stand_in.received();
    assert_eq!(calls(&received), [
        "GET /repos/your-org/your-repo/pulls?state=open&head=your-org:security/auto-clean",
        "POST /repos/your-org/your-repo/pulls",
        "DELETE /repos/your-org/your-repo/issues/7/labels/security%3A%20partial",
    ]);
    assert_eq!(header(&received[1], "Authorization"), Some("Bearer fake-token-for-tests"));
    assert_eq!(header(&received[1], "Content-Type"), Some("application/json"));
    let body = String::from_utf8(received[1].body.clone()).unwrap();
    assert_eq!(body, r#"{"title": "security: auto-remediate worm indicators", "head": "security/auto-clean", "base": "main", "body": "the body"}"#);
    assert_eq!(*publisher.pushed_to.borrow(), ["your-org/your-repo"]);
}

#[test]
fn an_open_pull_request_is_updated_and_never_duplicated() {
    let sandbox = Isolated::new("pull-request-updated").unwrap();
    let stand_in = LoopbackGithub::start(vec![(200, r#"[{"number": 3, "html_url": "u"}]"#.into()), (200, "{}".into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let publisher = ScriptedPublisher::new(vec![Ok(())]);
    let patches = sandbox.root().join("patches");
    let submission = Submission { fetch: &fetch, publisher: &publisher, token: Some(TOKEN), patches_dir: &patches };
    let wanted = issue();
    let result = submit_change_pr(&submission, &change(&wanted));
    assert_eq!((result.kind, result.number, result.updated), (SubmitKind::PullRequest, Some(3), true));
    let received = stand_in.received();
    assert_eq!(calls(&received)[1], "PATCH /repos/your-org/your-repo/issues/3");
    assert_eq!(String::from_utf8(received[1].body.clone()).unwrap(), r#"{"title": "security: auto-remediate worm indicators", "body": "the body"}"#);
}

#[test]
fn a_branch_the_policy_refuses_is_kept_as_a_patch_and_filed_as_one_issue_without_a_fork() {
    let sandbox = Isolated::new("pull-request-refused").unwrap();
    let stand_in = LoopbackGithub::start(vec![(200, "[]".into()), (201, r#"{"number": 9, "html_url": "i"}"#.into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let publisher = ScriptedPublisher::new(vec![Err("! [rejected] (non-fast-forward)".into())]);
    let patches = sandbox.root().join("patches");
    let submission = Submission { fetch: &fetch, publisher: &publisher, token: Some(TOKEN), patches_dir: &patches };
    let wanted = issue();
    let result = submit_change_pr(&submission, &change(&wanted));
    assert_eq!((result.kind, result.push_reason.as_deref()), (SubmitKind::Floor, Some("occupied")));
    assert_eq!(result.issue_note.as_deref(), Some("opened issue #9 (i)"));
    assert!(patches.join("your-org-your-repo.patch").is_file());
    assert_eq!(calls(&stand_in.received()), ["GET /repos/your-org/your-repo/issues?state=open&per_page=100&labels=stayawake-security", "POST /repos/your-org/your-repo/issues"]);
}

#[test]
fn an_issue_already_open_under_the_label_is_named_and_not_filed_again() {
    let _sandbox = Isolated::new("pull-request-issue").unwrap();
    let stand_in = LoopbackGithub::start(vec![(200, r#"[{"number": 4}]"#.into())]).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let note = file_dedup_issue(&fetch, "your-org", "your-repo", &issue(), Some(TOKEN));
    assert_eq!(note.as_deref(), Some("an open issue already tracks this (#4)"));
    assert_eq!(stand_in.received().len(), 1);
}

#[test]
fn a_refused_push_names_its_reason() {
    let cases = [
        ("fatal: could not read Username for 'https://github.com': terminal prompts disabled", "auth"),
        ("fatal: Authentication failed for 'https://github.com/your-org/your-repo.git/'", "auth"),
        ("remote: Permission to your-org/your-repo.git denied to someone.\nfatal: The requested URL returned error: 403", "forbidden"),
        ("! [rejected] fix -> fix (non-fast-forward)", "occupied"),
        ("fatal: unable to access 'https://github.com/': Could not resolve host: github.com", "network"),
    ];
    for (said, reason) in cases {
        assert_eq!(classify_push_stderr(said).reason, reason, "{said}");
    }
}
