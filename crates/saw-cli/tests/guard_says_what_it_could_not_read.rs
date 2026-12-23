//! Tests that `saw guard` names a workflow, a list or a branch's rules it could not read, and calls nothing unprotected or healthy for it.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::guard::{self, GuardRun};
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::base64::encode_base64;

const LATEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WORKFLOWS: &str = "/repos/acme/app/contents/.github/workflows";
const RELEASES: [(&str, u16, &str); 3] = [
    ("/repos/Ndevu12/SAW_GUARD/releases/latest", 200, r#"{"tag_name": "v1.4.0"}"#),
    ("/repos/Ndevu12/SAW_GUARD/commits/refs/tags/v1.4.0", 200, r#"{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
    ("/repos/Ndevu12/stayAwakeBot/releases/latest", 200, r#"{"tag_name": "v0.21.0"}"#),
];

/// What GitHub answered with, and what it was asked to change.
struct Said {
    out: String,
    err: String,
    status: u8,
    changes: Vec<String>,
}

/// Run a guard command against the scripted answers, each kept by how its address ends.
fn run(isolated: &Isolated, argv: &[&str], script: &[(&str, u16, &str)], signed_in: bool) -> Said {
    let argv: Vec<String> = std::iter::once("guard").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let changes = Mutex::new(Vec::new());
    let transport = |request: &Request| {
        if request.method != "GET" {
            changes.lock().unwrap().push(format!("{} {}", request.method, request.url));
        }
        match script.iter().chain(&RELEASES).find(|(url, _, _)| request.url.ends_with(url)) {
            Some((_, status, body)) => Ok(Response { status: *status, headers: Vec::new(), body: body.as_bytes().to_vec() }),
            None => Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() }),
        }
    };
    let source = signed_in.then_some(TokenSource::Gh);
    let sign_in = move || SignIn { token: source.map(|_| "fake".to_string()), source, reported: Vec::new() };
    let needs = GuardRun { environment: isolated.sandbox().env(), output_is_terminal: false, error_is_terminal: false, transport: &transport, sign_in: &sign_in, acting_token: &|token, _, _| (token.map(String::from), None) };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = guard::run(&parsed, &needs, &mut out, &mut err);
    Said { out: String::from_utf8(out).unwrap(), err: String::from_utf8(err).unwrap(), status, changes: changes.into_inner().unwrap() }
}

fn gate() -> String {
    format!("on: pull_request\njobs:\n  scan:\n    permissions: {{contents: read}}\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{LATEST_SHA}\n        with: {{pr-comment: true, version: 0.21.0}}\n")
}

/// A checkout of `acme/app` with workflows by name.
fn checkout(isolated: &Isolated, name: &str, workflows: &[(&str, &str)]) -> String {
    let repo = isolated.root().join("home").join(name);
    for folder in [".git/objects", ".git/refs", ".github/workflows"] {
        fs::create_dir_all(repo.join(folder)).unwrap();
    }
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(repo.join(".git/config"), "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n").unwrap();
    for (file, text) in workflows {
        fs::write(repo.join(".github/workflows").join(file), text).unwrap();
    }
    repo.display().to_string()
}

/// Close a workflow of a checkout to reading, false where this account reads it anyway.
fn closed_to_reading(repo: &str, file: &str) -> bool {
    let path = Path::new(repo).join(".github/workflows").join(file);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    fs::read(&path).is_err()
}

fn contents(text: &str) -> String {
    format!(r#"{{"encoding": "base64", "content": "{}"}}"#, encode_base64(text.as_bytes()))
}

#[test]
fn a_repository_whose_workflow_cannot_be_read_is_not_called_unprotected() {
    let isolated = Isolated::new("guard-unread-only").unwrap();
    let repo = checkout(&isolated, "app", &[("scan.yml", &gate())]);
    if !closed_to_reading(&repo, "scan.yml") {
        return;
    }
    let said = run(&isolated, &["check", &repo, "--fail"], &[], false);
    assert!(said.status == 1 && said.out.contains(".github/workflows/scan.yml could not be read: ") && !said.out.contains("No worm gate"), "{}", said.out);
    let said = run(&isolated, &["drift", &repo], &[], true);
    assert!(said.status == 2 && said.out.contains("0 UNPROTECTED, 1 errored") && said.changes.is_empty(), "{}", said.out);
}

#[test]
fn a_gate_beside_a_workflow_that_cannot_be_read_is_not_verified_and_its_issue_stays_open() {
    let isolated = Isolated::new("guard-unread-beside").unwrap();
    let repo = checkout(&isolated, "app", &[("scan.yml", &gate()), ("weekly.yml", &gate())]);
    if !closed_to_reading(&repo, "weekly.yml") {
        return;
    }
    let said = run(&isolated, &["check", &repo, "--fail"], &[], false);
    assert!(said.status == 1 && said.out.contains("unreadable  \u{2014} `.github/workflows/weekly.yml`: ") && said.out.ends_with(", 1 unreadable in part.\n"), "{}", said.out);
    let open = [("&labels=saw-guard-drift", 200, r#"[{"title": "SAW Guard protection needs attention", "number": 4}]"#), ("/issues/4", 200, "{}")];
    let said = run(&isolated, &["drift", &repo], &open, true);
    assert!(said.status == 2 && said.changes.is_empty(), "{}{:?}", said.out, said.changes);
}

#[test]
fn a_workflow_whose_yaml_cannot_be_read_is_named() {
    let isolated = Isolated::new("guard-not-yaml").unwrap();
    let named = "unreadable YAML  \u{2014} `.github/workflows/build.yml`. Check it, then run this again.";
    let gated = checkout(&isolated, "gated", &[("build.yml", "on: [push\njobs:\n"), ("scan.yml", &gate())]);
    let said = run(&isolated, &["check", &gated, "--fail"], &[], false);
    assert!(said.status == 0 && said.out.contains(named), "{}", said.out);
    let bare = checkout(&isolated, "bare", &[("build.yml", "on: [push\njobs:\n")]);
    let said = run(&isolated, &["check", &bare], &[], false);
    assert!(said.out.contains("No worm gate found") && said.out.contains(named), "{}", said.out);
}

#[test]
fn a_workflow_github_does_not_return_is_named() {
    let isolated = Isolated::new("guard-remote-unread").unwrap();
    let listed = r#"[{"type": "file", "name": "scan.yml", "path": ".github/workflows/scan.yml"}]"#;
    let refused = [(WORKFLOWS, 200, listed), ("/contents/.github/workflows/scan.yml", 403, "{}")];
    let said = run(&isolated, &["check", "--remote", "acme/app", "--fail"], &refused, true);
    assert!(said.status == 1 && said.out.contains(".github/workflows/scan.yml could not be read: your sign-in has no access to it"), "{}", said.out);
    let said = run(&isolated, &["drift", "--repo", "acme/app"], &refused, true);
    assert!(said.status == 2 && said.changes.is_empty(), "{}{:?}", said.out, said.changes);
}

#[test]
fn a_branch_whose_rules_cannot_be_read_is_not_said_to_leave_the_gate_out() {
    let isolated = Isolated::new("guard-rules-unread").unwrap();
    let listed = r#"[{"type": "file", "name": "scan.yml", "path": ".github/workflows/scan.yml"}]"#;
    let text = contents(&gate());
    let workflows = [(WORKFLOWS, 200, listed), ("/contents/.github/workflows/scan.yml", 200, text.as_str())];
    let rules = "/rules/branches/main?per_page=100&page=1";
    let check = |more: &[(&str, u16, &str)], signed_in| run(&isolated, &["check", "--remote", "acme/app", "--fail"], &[&workflows[..], more].concat(), signed_in);
    let refused = check(&[("/branches/main/protection", 403, "{}"), (rules, 200, "[]")], true);
    assert!(refused.status == 1 && refused.out.contains("the protection of main could not be read: your sign-in has no access to it") && !refused.out.contains("does NOT require"), "{}", refused.out);
    for (status, body) in [(404, "{}"), (403, r#"{"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."}"#)] {
        let without = check(&[("/branches/main/protection", status, body), (rules, status, body)], true);
        assert!(without.status == 1 && without.out.contains("does NOT require"), "{}", without.out);
    }
    let required = check(&[("/branches/main/protection", 403, "{}"), (rules, 200, r#"[{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "scan"}]}}]"#)], true);
    assert!(required.status == 0 && required.out.contains("required"), "{}", required.out);
    let signed_out = check(&[], false);
    assert!(signed_out.status == 0 && signed_out.out.contains("not known to be required  \u{2014} run `gh auth login` to see whether main requires it"), "{}", signed_out.out);
}

#[test]
fn a_list_of_repositories_cut_short_fails_the_run() {
    let isolated = Isolated::new("guard-list-unread").unwrap();
    for command in ["check", "drift"] {
        let nothing = run(&isolated, &[command, "--org", "acme"], &[], true);
        assert!(nothing.status == 2 && nothing.out.contains("list of repositories could not be read to its end"), "{}", nothing.out);
        let named_too = run(&isolated, &[command, "--org", "acme", "--repo", "acme/app"], &[(WORKFLOWS, 404, "{}")], true);
        assert!(named_too.out.contains("list of repositories could not be read to its end"), "{}", named_too.out);
        assert_eq!((named_too.status, run(&isolated, &["check", "--org", "acme", "--repo", "acme/app", "--fail"], &[(WORKFLOWS, 404, "{}")], true).status), (if command == "check" { 0 } else { 2 }, 1));
    }
}

#[test]
fn a_drift_issue_that_cannot_be_listed_or_opened_is_reported_with_its_reason() {
    let isolated = Isolated::new("guard-issue-unfiled").unwrap();
    let bare = checkout(&isolated, "app", &[("build.yml", "on: push\njobs: {}\n")]);
    let unlisted = run(&isolated, &["drift", &bare], &[("&labels=saw-guard-drift", 403, "no access")], true);
    assert!(unlisted.status == 2 && unlisted.changes.is_empty(), "{:?}", unlisted.changes);
    assert!(unlisted.out.contains("GitHub refused its list of open issues") && unlisted.err.contains("GitHub API error: 403 no access"), "{}{}", unlisted.out, unlisted.err);
    let none_open = [("&labels=saw-guard-drift", 200, "[]"), ("&labels=worm-guard-drift", 200, "[]"), ("/repos/acme/app/issues", 410, "issues are off")];
    let unopened = run(&isolated, &["drift", &bare], &none_open, true);
    assert!(unopened.out.contains("could not open the drift issue") && unopened.err.contains("GitHub API error: 410 issues are off"), "{}{}", unopened.out, unopened.err);
    assert!(unopened.out.ends_with("that your sign-in may change them, then run this again.\n"), "{}", unopened.out);
    let gated = checkout(&isolated, "gated", &[("scan.yml", &gate())]);
    let unclosed = run(&isolated, &["drift", &gated, &bare], &[("&labels=saw-guard-drift", 200, r#"[{"title": "SAW Guard protection needs attention", "number": 4}]"#), ("/issues/4", 403, "no")], true);
    assert!(unclosed.status == 2 && unclosed.out.contains("[failed  ]"), "{}", unclosed.out);
}

#[test]
fn a_workflow_is_read_whatever_characters_its_name_holds() {
    let isolated = Isolated::new("guard-remote-names").unwrap();
    let listed = r#"[{"type": "file", "name": "déploi ement.yml", "path": ".github/workflows/déploi ement.yml"}]"#;
    let text = contents(&gate());
    let answers = [(WORKFLOWS, 200, listed), ("/contents/.github/workflows/d%C3%A9ploi%20ement.yml", 200, text.as_str())];
    let said = run(&isolated, &["check", "--remote", "acme/app"], &answers, true);
    assert!(said.out.contains("SAW Guard gate found \u{2014} .github/workflows/déploi ement.yml") && !said.out.contains("unreadable  \u{2014}"), "{}", said.out);
}

#[test]
fn an_answer_of_another_shape_is_not_taken_for_an_empty_one() {
    let isolated = Isolated::new("guard-other-shapes").unwrap();
    for body in ["{}", "", r#"{"message": "try again"}"#] {
        let listing = [("/orgs/acme/repos?per_page=100&page=1&type=all", 200, body), (WORKFLOWS, 200, body)];
        let list = run(&isolated, &["check", "--org", "acme", "--fail"], &listing, true);
        assert!(list.status == 2 && list.out.contains("list of repositories could not be read to its end"), "{}", list.out);
        let workflows = run(&isolated, &["drift", "--repo", "acme/app"], &listing, true);
        assert!(workflows.status == 2 && workflows.changes.is_empty() && !workflows.out.contains("no CI"), "{}{:?}", workflows.out, workflows.changes);
        let listed = r#"[{"type": "file", "name": "scan.yml", "path": ".github/workflows/scan.yml"}]"#;
        let uses = contents("on: push\njobs:\n  scan:\n    steps:\n      - uses: ./scan\n");
        let action = [(WORKFLOWS, 200, listed), ("/contents/.github/workflows/scan.yml", 200, uses.as_str()), ("/contents/scan/action.yml", 200, body)];
        let action = run(&isolated, &["drift", "--repo", "acme/app"], &action, true);
        assert!(action.status == 2 && action.changes.is_empty() && action.out.contains("scan/action.yml could not be read"), "{}{:?}", action.out, action.changes);
        let gated = contents(&gate());
        let protection = [(WORKFLOWS, 200, listed), ("/contents/.github/workflows/scan.yml", 200, gated.as_str()), ("/branches/main/protection", 200, body), ("/rules/branches/main?per_page=100&page=1", 200, "[]")];
        let protection = run(&isolated, &["check", "--remote", "acme/app", "--fail"], &protection, true);
        assert!(protection.status == 1 && protection.out.contains("does NOT require") == (body.starts_with('{')), "{body}: {}", protection.out);
    }
}

#[test]
fn a_healthy_repository_with_its_issues_switched_off_passes_drift() {
    let isolated = Isolated::new("guard-issues-off").unwrap();
    let gated = checkout(&isolated, "gated", &[("scan.yml", &gate())]);
    let off = [("&labels=saw-guard-drift", 410, "{}"), ("&labels=worm-guard-drift", 410, "{}")];
    let said = run(&isolated, &["drift", &gated], &off, true);
    assert!(said.status == 0 && said.changes.is_empty() && said.err.is_empty(), "{}{}", said.out, said.err);
}

#[test]
fn an_outdated_gate_beside_a_workflow_that_cannot_be_read_names_both() {
    let isolated = Isolated::new("guard-behind-unread").unwrap();
    let outdated = gate().replace(LATEST_SHA, &"b".repeat(40));
    let repo = checkout(&isolated, "app", &[("scan.yml", &outdated), ("weekly.yml", &gate())]);
    if !closed_to_reading(&repo, "weekly.yml") {
        return;
    }
    let open = [("&labels=saw-guard-drift", 200, r#"[{"title": "SAW Guard protection needs attention", "number": 4}]"#), ("/issues/4", 200, "{}")];
    let said = run(&isolated, &["drift", &repo], &open, true);
    assert!(said.status == 2 && said.changes.len() == 1, "{:?}", said.changes);
    assert!(said.out.contains("updated drift issue #4 \u{b7} .github/workflows/weekly.yml could not be read: ") && said.out.contains(", 1 unreadable in part"), "{}", said.out);
    let document = run(&isolated, &["drift", &repo, "--json"], &open, true).out;
    assert!(document.contains("weekly.yml could not be read: "), "{document}");
}

#[test]
fn what_github_answers_reaches_the_terminal_without_escapes_and_json_is_always_written() {
    let isolated = Isolated::new("guard-escapes").unwrap();
    let gated = checkout(&isolated, "gated", &[("scan.yml", &gate())]);
    let escape = "\u{1b}]0;title\u{7}no";
    let said = run(&isolated, &["drift", &gated], &[("&labels=saw-guard-drift", 403, escape)], true);
    assert!(said.err.contains("GitHub API error: 403 ") && !said.err.contains(['\u{1b}', '\u{7}']), "{:?}", said.err);
    let listing = run(&isolated, &["drift", "--org", "acme", "--json"], &[], true);
    assert!(listing.status == 2 && listing.out.contains("\"results\": []"), "{}", listing.out);
}
