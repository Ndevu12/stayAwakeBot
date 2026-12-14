//! The branch-protection check reads GitHub through the fetch it is given, and says when it could
//! not check the gate.

use std::cell::RefCell;

use saw_domains::host::models::{ids_of, WORM_GATE_UNCHECKED_ID};
use saw_domains::host::remote::{check_branch_protection, GateJob, GateProbe};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fixture-token-value";

fn answer(status: u16, body: &str) -> Result<Response, NetworkError> {
    Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
}

fn serve(classic: &'static str, rules: &'static str) -> impl Fn(&Request) -> Result<Response, NetworkError> {
    move |request: &Request| match request.url.contains("/protection") {
        true if classic.is_empty() => answer(404, "{}"),
        true => answer(200, classic),
        false => answer(200, rules),
    }
}

fn no_gate(_: &str, _: Option<&str>) -> GateProbe {
    GateProbe::default()
}

#[test]
fn an_unprotected_branch_is_one_warning_and_the_token_stays_out_of_the_address() {
    let _sandbox = Isolated::new("host-remote").unwrap();
    let seen = RefCell::new(Vec::new());
    let fetch = |request: &Request| {
        seen.borrow_mut().push(request.clone());
        answer(404, "{\"message\": \"Not Found\"}")
    };
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "release/1 x", &fetch, &no_gate);
    assert_eq!(ids_of(&issues), ["branch-unprotected"]);
    let seen = seen.borrow();
    assert_eq!(seen[0].url, "https://api.github.com/repos/octo/repo/branches/release/1%20x/protection");
    assert_eq!(seen[1].url, "https://api.github.com/repos/octo/repo/rules/branches/release/1%20x?per_page=100&page=1");
    assert!(seen.iter().all(|request| !request.url.contains(TOKEN)));
    assert!(seen[0].headers.contains(&("Authorization".to_string(), format!("Bearer {TOKEN}"))));
}

#[test]
fn the_gate_job_must_be_a_required_check() {
    let classic = r#"{"required_status_checks": {"contexts": ["build"], "checks": [{"context": "SAW Guard / scan"}]}}"#;
    let gate = |_: &str, _: Option<&str>| GateProbe { gate: Some(GateJob { workflow: ".github/workflows/g.yml".into(), job: "guard".into() }), cause: None };
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve(classic, "[]"), &gate);
    assert_eq!(ids_of(&issues), ["saw-guard-not-required"]);
    assert_eq!(issues[0].remediation, "Add “guard” to the required status checks of its branch protection.");
    assert!(check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve(classic, "[]"), &no_gate).is_empty());
}

#[test]
fn a_ruleset_alone_protects_and_its_checks_count() {
    let rules = r#"[{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "worm-scan"}]}}]"#;
    assert!(check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("", rules), &no_gate).is_empty());
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("", r#"[{"type": "deletion"}]"#), &no_gate);
    assert_eq!(issues[0].remediation, "Add 'SAW Guard — block infected merges' to the required status checks of the ruleset that protects it.");
}

#[test]
fn what_could_not_be_checked_is_reported_unknown() {
    let refused = |_: &Request| -> Result<Response, NetworkError> { panic!("no request without a token") };
    assert!(check_branch_protection(None, Some(TOKEN), "main", &refused, &no_gate).is_empty());
    for (slug, token) in [("octo", Some(TOKEN)), ("octo/repo", None), ("octo/repo", Some(""))] {
        let issues = check_branch_protection(Some(slug), token, "main", &refused, &no_gate);
        assert_eq!((ids_of(&issues), issues[0].severity.as_str()), (vec![WORM_GATE_UNCHECKED_ID], "unknown"));
    }
    let unread = |_: &str, _: Option<&str>| GateProbe { gate: None, cause: Some("forbidden".into()) };
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("{}", "[]"), &unread);
    assert_eq!(issues[0].detail, "octo/repo@main is protected by branch protection, but its workflows could not be read (can't read octo/repo — is it private, or does the token lack repo scope?), so whether an infected PR can merge is unknown.");
}
