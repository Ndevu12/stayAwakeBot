//! `saw guard check` and `saw guard drift` keep control characters from a repository's names and
//! GitHub's answers off the terminal, and out of the tracking issue drift opens.

use std::cell::RefCell;

use saw_domains::gate::{drift_one, IssueTracker};
use saw_model::gate::{FoundGate, Freshness, FreshnessState, GradedStep, GuardStatus, Pin, RequirementUnread, UnreadFile};
use saw_platform::network::{NetworkError, Request, Response};
use saw_present::guard_output::check::render_status;
use saw_present::guard_output::drift::render_drift;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

/// A clear-screen, a window title and a bell.
const ESCAPES: &str = "\u{1b}[2J\u{1b}]0;title\u{7}";

fn step(fresh: FreshnessState, scanner: FreshnessState) -> GradedStep {
    let gate = FoundGate {
        workflow: SurrogateText::from(format!(".github/workflows/s{ESCAPES}.yml").as_str()),
        job: format!("scan{ESCAPES}"),
        action_ref: format!("{ESCAPES}0123456789ab"),
        pin: Pin::Tag,
        pinned_scanner: Some(format!("0.1{ESCAPES}")),
    };
    let grade = |state| Freshness::new(state, Some(&format!("v9{ESCAPES}")), &format!("pinned v1{ESCAPES}"));
    GradedStep { gate, fresh: grade(fresh), scanner: grade(scanner) }
}

fn gated(step: GradedStep) -> GuardStatus {
    GuardStatus { present: true, gate: Some(step.clone()), other_steps: vec![step], ..GuardStatus::default() }
}

/// Run the drift check against a GitHub that has no open issue, keeping each issue body sent.
fn drift(status: &GuardStatus) -> (String, Vec<String>) {
    let sent = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let body = request.body.as_deref().map(|bytes| String::from_utf8_lossy(bytes).to_string());
        if let Some(text) = body.as_deref().and_then(|body| loads(body).ok()).and_then(|fields| fields.get("body")) {
            sent.borrow_mut().push(text.display_text());
        }
        let answer = if request.method == "GET" { "[]" } else { "{\"number\": 7}" };
        Ok(Response { status: if request.method == "GET" { 200 } else { 201 }, headers: Vec::new(), body: answer.as_bytes().to_vec() })
    };
    let mut tracker = IssueTracker { fetch: &fetch, token: Some("token"), owner: "owner", name: "repo", reported: Vec::new() };
    let outcome = drift_one(status, "owner/repo", Some(&mut tracker));
    (render_drift(&outcome, false), sent.into_inner())
}

fn controls(text: &str) -> Vec<char> {
    text.chars().filter(|ch| ch.is_control() && *ch != '\n').collect()
}

#[test]
fn a_gate_behind_its_release_is_told_without_the_names_control_characters() {
    let (line, bodies) = drift(&gated(step(FreshnessState::Behind, FreshnessState::Behind)));
    assert_eq!(controls(&line), Vec::<char>::new(), "{line:?}");
    assert!(!bodies.is_empty(), "no issue was opened");
    for body in &bodies {
        assert_eq!(controls(body), Vec::<char>::new(), "{body:?}");
    }
}

#[test]
fn a_gate_not_compared_is_told_without_the_reasons_control_characters() {
    let (line, bodies) = drift(&gated(step(FreshnessState::Unknown, FreshnessState::Unknown)));
    assert_eq!(controls(&line), Vec::<char>::new(), "{line:?}");
    for body in &bodies {
        assert_eq!(controls(body), Vec::<char>::new(), "{body:?}");
    }
}

#[test]
fn a_check_that_failed_is_told_without_the_errors_control_characters() {
    let status = GuardStatus { error: Some(format!("could not read .github/workflows/s{ESCAPES}.yml")), ..GuardStatus::default() };
    let (line, bodies) = drift(&status);
    assert_eq!(controls(&line), Vec::<char>::new(), "{line:?}");
    for body in &bodies {
        assert_eq!(controls(body), Vec::<char>::new(), "{body:?}");
    }
}

#[test]
fn a_file_that_could_not_be_read_is_told_without_its_names_control_characters() {
    let mut status = gated(step(FreshnessState::Fresh, FreshnessState::Fresh));
    status.unread = vec![UnreadFile { path: SurrogateText::from(format!(".github/workflows/u{ESCAPES}.yml").as_str()), why: format!("denied{ESCAPES}") }];
    let (line, bodies) = drift(&status);
    assert_eq!(controls(&line), Vec::<char>::new(), "{line:?}");
    for body in &bodies {
        assert_eq!(controls(body), Vec::<char>::new(), "{body:?}");
    }
}

fn checked(status: &GuardStatus) -> String {
    render_status(status, false).with_surrogates_replaced()
}

#[test]
fn a_check_tells_a_gate_not_compared_without_the_details_control_characters() {
    for state in [FreshnessState::Floating, FreshnessState::Unknown, FreshnessState::Behind] {
        let shown = checked(&gated(step(state, state)));
        assert_eq!(controls(&shown), Vec::<char>::new(), "{shown:?}");
    }
}

#[test]
fn a_check_tells_an_unread_file_and_an_unread_rule_without_their_control_characters() {
    let mut status = gated(step(FreshnessState::Fresh, FreshnessState::Fresh));
    status.unread = vec![UnreadFile { path: SurrogateText::from(format!("u{ESCAPES}.yml").as_str()), why: format!("denied{ESCAPES}") }];
    status.branch = Some("main".to_string());
    status.requirement_unread = Some(RequirementUnread::Failed(format!("refused{ESCAPES}")));
    let shown = checked(&status);
    assert_eq!(controls(&shown), Vec::<char>::new(), "{shown:?}");
    let failed = checked(&GuardStatus { error: Some(format!("could not read s{ESCAPES}.yml")), ..GuardStatus::default() });
    assert_eq!(controls(&failed), Vec::<char>::new(), "{failed:?}");
}

#[test]
fn a_check_names_the_rule_that_requires_the_gate_without_its_control_characters() {
    let mut status = gated(step(FreshnessState::Fresh, FreshnessState::Fresh));
    status.branch = Some("main".to_string());
    status.required = Some(true);
    status.protected_by = format!("by the ruleset r{ESCAPES}");
    let shown = checked(&status);
    assert_eq!(controls(&shown), Vec::<char>::new(), "{shown:?}");
}
