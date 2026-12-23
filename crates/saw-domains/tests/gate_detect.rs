//! The SAW Guard gate is found by the action a step uses, graded by its pin and configuration, and
//! read from a remote repository through the fetch it is given.

use std::cell::RefCell;
use std::collections::BTreeMap;

use saw_domains::gate::{find_saw_guard, find_saw_guard_refs, grade_config, probe_remote_gate, Pin};
use saw_platform::network::github::ReadCause;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const TOKEN: &str = "fixture-token-value";

fn one(text: &str) -> BTreeMap<SurrogateText, String> {
    BTreeMap::from([(SurrogateText::from(".github/workflows/w.yml"), text.to_string())])
}

fn answer(status: u16, body: &str) -> Result<Response, NetworkError> {
    Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
}

#[test]
fn a_pinned_gate_on_pull_requests_is_found_with_its_job_and_pin() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let text = format!("on: pull_request\njobs:\n  scan:\n    name: Worm scan\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{SHA}  # v1.2.3\n");
    let found = find_saw_guard_refs(&one(&text));
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].job.as_str(), found[0].action_ref.as_str(), found[0].pin, found[0].guards_changes), ("Worm scan", SHA, Pin::Sha, true));
}

#[test]
fn a_tag_a_branch_and_a_schedule_are_graded_apart() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let tag = find_saw_guard_refs(&one("on: push\njobs:\n  a:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@v1.2.3\n"));
    assert_eq!((tag[0].pin, tag[0].guards_changes), (Pin::Tag, true));
    let scheduled = find_saw_guard_refs(&one("on: schedule\njobs:\n  a:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@main\n"));
    assert_eq!((scheduled[0].pin, scheduled[0].guards_changes), (Pin::Floating, false));
}

#[test]
fn a_job_waiting_on_a_job_that_never_runs_does_not_guard_every_change() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let text = "on: push\njobs:\n  a:\n    if: ${{ false }}\n    steps: [{run: x}]\n  b:\n    needs: a\n    steps:\n      - uses: Ndevu12/SAW_GUARD@v1.0.0\n";
    assert!(!find_saw_guard_refs(&one(text))[0].guards_changes);
}

#[test]
fn malformed_yaml_and_other_actions_find_nothing() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    assert!(find_saw_guard(&one("on: [push\njobs:\n")).is_none());
    assert!(find_saw_guard(&one("on: push\njobs:\n  a:\n    steps:\n      - uses: Ndevu12/SAW_GUARD/sub@v1.0.0\n")).is_none());
}

#[test]
fn the_configuration_names_dropped_inputs_silence_and_standing_write() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let text = format!("on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{SHA}\n        with:\n          comment: true\n          fail-on: never\n");
    let config = grade_config(&find_saw_guard(&one(&text)).unwrap());
    assert_eq!(config.ignored_inputs, ["comment"]);
    assert!(config.reports_nothing && config.report_only && config.standing_write && !config.write_unstated);
}

#[test]
fn a_release_that_always_comments_reports_where_the_job_may_write_to_pull_requests() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let reports = |on: &str, permissions: &str, pinned: &str, inputs: &str| {
        let text = format!("on: {on}\n{permissions}jobs:\n  scan:\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{pinned}\n        with: {{{inputs}}}\n");
        !grade_config(&find_saw_guard_refs(&one(&text))[0]).reports_nothing
    };
    const MAY_COMMENT: &str = "permissions: {contents: read, pull-requests: write}\n";
    for pinned in [SHA, "v0.3.0", "v1"] {
        assert!(reports("[push, pull_request]", MAY_COMMENT, pinned, "version: 0.20.0"), "{pinned}");
    }
    assert!(reports("pull_request", "permissions: write-all\n", SHA, ""));
    for pinned in ["7d3ef571f0094c223902fcfc500838abc46e1d7b", "7D3EF571F0094C223902FCFC500838ABC46E1D7B", "v0.2.0", "v0.1.4"] {
        assert!(!reports("pull_request", MAY_COMMENT, pinned, "version: 0.20.0"), "{pinned}");
        assert!(reports("pull_request", MAY_COMMENT, pinned, "pr-comment: true"), "{pinned}");
    }
    for (on, permissions) in [("push", MAY_COMMENT), ("pull_request_target", MAY_COMMENT), ("pull_request", ""), ("pull_request", "permissions: {pull-requests: read}\n"), ("pull_request", "permissions: read-all\n")] {
        assert!(!reports(on, permissions, SHA, ""), "{on} {permissions}");
    }
}

#[test]
fn the_weakest_gate_that_guards_every_change_answers() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let text = format!(
        "on: push\njobs:\n  good:\n    permissions: {{}}\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{SHA}\n        with: {{pr-comment: true}}\n  weak:\n    permissions: write-all\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{SHA}\n"
    );
    assert_eq!(find_saw_guard(&one(&text)).unwrap().job, "weak");
}

#[test]
fn a_remote_probe_reads_the_folder_then_each_workflow_with_main_s_headers() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let seen = RefCell::new(Vec::new());
    let fetch = |request: &Request| {
        seen.borrow_mut().push(request.clone());
        if request.url.ends_with("/contents/.github/workflows") {
            answer(200, r#"[{"type": "file", "name": "a.yml", "path": ".github/workflows/a.yml"}, {"type": "dir", "name": "x.yml", "path": "x"}]"#)
        } else {
            answer(200, r#"{"encoding": "base64", "content": "b246IHB1c2gKam9iczoKICBhOgogICAgc3RlcHM6CiAgICAgIC0gdXNlczogTmRl\ndnUxMi9TQVdfR1VBUkRAdjEuMi4zCg=="}"#)
        }
    };
    let probe = probe_remote_gate("octo/repo", Some(TOKEN), &fetch);
    assert_eq!((probe.gate.unwrap().pin, probe.cause), (Pin::Tag, None));
    let seen = seen.borrow();
    let urls: Vec<&str> = seen.iter().map(|request| request.url.as_str()).collect();
    assert_eq!(urls, ["https://api.github.com/repos/octo/repo/contents/.github/workflows", "https://api.github.com/repos/octo/repo/contents/.github/workflows/a.yml"]);
    assert!(seen[0].headers.contains(&("Authorization".to_string(), format!("Bearer {TOKEN}"))));
}

#[test]
fn a_read_failure_is_named_and_a_missing_folder_is_no_gate() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let forbidden = |_: &Request| answer(403, "{}");
    assert_eq!(probe_remote_gate("octo/repo", None, &forbidden).cause, Some(ReadCause::Forbidden));
    let missing = |_: &Request| answer(404, "{}");
    assert_eq!(probe_remote_gate("octo/repo", None, &missing), Default::default());
    let unreachable = |_: &Request| Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() });
    assert_eq!(probe_remote_gate("octo/repo", None, &unreachable).cause, Some(ReadCause::Network));
    assert_eq!(probe_remote_gate("octo", None, &unreachable), Default::default());
}

#[test]
fn jobs_that_each_wait_on_both_jobs_before_them_are_answered_at_once() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let mut text = String::from("on: push\njobs:\n  l0a: {steps: [{run: x}]}\n  l0b: {steps: [{run: x}]}\n");
    for level in 1..60 {
        for side in ["a", "b"] {
            text.push_str(&format!("  l{level}{side}: {{needs: [l{}a, l{}b], steps: [{{run: x}}]}}\n", level - 1, level - 1));
        }
    }
    text.push_str("  scan:\n    needs: [l59a, l59b]\n    steps:\n      - uses: Ndevu12/SAW_GUARD@v1.0.0\n");
    assert!(find_saw_guard_refs(&one(&text))[0].guards_changes);
}

#[test]
fn a_chain_of_waiting_jobs_past_the_limit_does_not_guard_every_change() {
    let _sandbox = Isolated::new("gate-detect").unwrap();
    let longest = saw_domains::gate::jobs::MOST_WAITING_JOBS;
    let mut text = format!("on: push\njobs:\n  scan:\n    needs: j{longest}\n    steps:\n      - uses: Ndevu12/SAW_GUARD@v1.0.0\n");
    for index in (1..=longest).rev() {
        text.push_str(&format!("  j{index}: {{needs: j{}, steps: [{{run: x}}]}}\n", index - 1));
    }
    text.push_str("  j0: {steps: [{run: x}]}\n");
    assert!(!find_saw_guard_refs(&one(&text))[0].guards_changes);
}
