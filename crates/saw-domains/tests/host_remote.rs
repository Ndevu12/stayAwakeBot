//! The branch-protection check reads GitHub through the fetch it is given, and says when it could
//! not check the gate.

use std::cell::RefCell;

use saw_domains::host::models::{ids_of, WORM_GATE_UNCHECKED_ID};
use saw_domains::host::remote::{check_branch_protection, read_error};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fixture-token-value";

fn answer(status: u16, body: &str) -> Result<Response, NetworkError> {
    Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
}

/// A workflow folder holding one file, `g.yml`, whose job `guard` runs the SAW Guard action.
const GATE_FOLDER: &str = r#"[{"name": "g.yml", "path": ".github/workflows/g.yml", "type": "file"}]"#;
/// `g.yml`'s contents answer: `on: push`, then job `guard` with one step using `Ndevu12/SAW_GUARD@v1.2.3`.
const GATE_FILE: &str = r#"{"encoding": "base64", "content": "b246IHB1c2gKam9iczoKICBndWFyZDoKICAgIHN0ZXBzOgogICAgICAtIHVzZXM6IE5kZXZ1MTIvU0FXX0dVQVJEQHYxLjIuMwo="}"#;

/// Serve a branch's classic protection (none when empty), its rules, and a workflow folder (none
/// when empty, `403` when `forbidden`).
fn serve(classic: &'static str, rules: &'static str, folder: &'static str) -> impl Fn(&Request) -> Result<Response, NetworkError> {
    move |request: &Request| {
        if request.url.ends_with("/contents/.github/workflows/g.yml") {
            return answer(200, GATE_FILE);
        }
        match (request.url.contains("/protection"), request.url.contains("/contents/")) {
            (true, _) if classic.is_empty() => answer(404, "{}"),
            (true, _) => answer(200, classic),
            (_, true) if folder.is_empty() => answer(404, "{}"),
            (_, true) if folder == "forbidden" => answer(403, "{}"),
            (_, true) => answer(200, folder),
            _ => answer(200, rules),
        }
    }
}

#[test]
fn an_unprotected_branch_is_one_warning_and_the_token_stays_out_of_the_address() {
    let _sandbox = Isolated::new("host-remote").unwrap();
    let seen = RefCell::new(Vec::new());
    let fetch = |request: &Request| {
        seen.borrow_mut().push(request.clone());
        answer(404, "{\"message\": \"Branch not protected\"}")
    };
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "release/1 x", &fetch);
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
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve(classic, "[]", GATE_FOLDER));
    assert_eq!(ids_of(&issues), ["saw-guard-not-required"]);
    assert_eq!(issues[0].remediation.as_str(), Some("Add “guard” to the required status checks of its branch protection."));
    assert!(check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve(classic, "[]", "")).is_empty());
}

#[test]
fn a_ruleset_alone_protects_and_its_checks_count() {
    let rules = r#"[{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "worm-scan"}]}}]"#;
    assert!(check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("", rules, "")).is_empty());
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("", r#"[{"type": "deletion"}]"#, ""));
    assert_eq!(issues[0].remediation.as_str(), Some("Add 'SAW Guard — block infected merges' to the required status checks of the ruleset that protects it."));
}

#[test]
fn what_could_not_be_checked_is_reported_unknown() {
    let refused = |_: &Request| -> Result<Response, NetworkError> { panic!("no request without a token") };
    assert!(check_branch_protection(None, Some(TOKEN), "main", &refused).is_empty());
    for (slug, token) in [("octo", Some(TOKEN)), ("octo/repo", None), ("octo/repo", Some(""))] {
        let issues = check_branch_protection(Some(slug), token, "main", &refused);
        assert_eq!((ids_of(&issues), issues[0].severity.as_str()), (vec![WORM_GATE_UNCHECKED_ID], "unknown"));
    }
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &serve("{}", "[]", "forbidden"));
    assert_eq!(issues[0].detail.as_str(), Some("octo/repo@main is protected by branch protection, but its workflows could not be read (can't read octo/repo — is it private, or does the token lack repo scope?), so whether an infected PR can merge is unknown."));
}

#[test]
fn a_protection_refused_to_the_sign_in_is_unknown_and_not_absent() {
    for (status, body) in [(403, r#"{"message": "Resource not accessible by personal access token"}"#), (404, r#"{"message": "Not Found"}"#)] {
        let refused = |request: &Request| if request.url.contains("/protection") { answer(status, body) } else { answer(200, "[]") };
        let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &refused);
        assert_eq!(ids_of(&issues), [WORM_GATE_UNCHECKED_ID]);
        assert!(issues[0].detail.with_surrogates_replaced().contains("does the token lack repo scope"));
    }
    let without_the_plan = |request: &Request| match request.url.contains("/contents/") {
        true => answer(404, "{}"),
        false => answer(403, r#"{"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."}"#),
    };
    let issues = check_branch_protection(Some("octo/repo"), Some(TOKEN), "main", &without_the_plan);
    assert_eq!(ids_of(&issues), ["branch-unprotected"]);
}

#[test]
fn a_read_error_shows_a_repository_name_without_control_characters() {
    for cause in ["unauthorized", "rate_limited", "forbidden", "network", "not_found"] {
        let said = read_error("acme/a\u{1b}[31m\u{7}\u{202e}b", cause, Some(3));
        assert!(said.contains("acme/a [31m  b") && !said.contains(['\u{1b}', '\u{7}', '\u{202e}']), "{said:?}");
        assert!(read_error("acme/app.js", cause, None).contains("acme/app.js"));
    }
}
