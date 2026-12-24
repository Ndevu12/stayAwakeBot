//! Tests for a scan's alerts: the GitHub issues opened and closed, the Slack summaries posted, the
//! notes printed, and where the token goes. Each request is answered from a script.

use std::cell::RefCell;

use saw_model::documents::scan::Finding;
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::network::{NetworkError, Request, Response};
use saw_present::scan_output::alerts::{AlertSettings, Alerting, send_alerts, utc_stamp};
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const SEARCH: &str = "https://api.github.com/search/issues?q=repo%3Ayour-org%2Fyour-repo+label%3Astayawakebot-security+state%3Aopen";

fn finding(confidence: &str) -> Finding {
    let text = format!(
        r#"{{"signature_id": "s|1", "category": "c", "severity": "high", "path": "a.js", "description": "d", "remediation": "manual", "line": 3, "evidence": null, "vector": null, "confidence": "{confidence}", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}}"#
    );
    serde_json::from_str(&text).unwrap()
}

fn result(target: &str, findings: Vec<Finding>, error: Option<&str>) -> ScanResult {
    let empty: ScanResult = serde_json::from_value(serde_json::json!({"target": target, "source": "local"})).unwrap();
    ScanResult { findings, error: error.map(str::to_string), ..empty }
}

fn fake_token() -> String {
    ["fake", "token", "for", "tests"].join("-")
}

fn settings(github: bool, slack: bool) -> AlertSettings {
    AlertSettings {
        token: github.then(fake_token),
        repository: github.then(|| ("your-org".to_string(), "your-repo".to_string())),
        slack_webhook: slack.then(|| "https://hooks.example.invalid/services/fake".to_string()),
        now: NOW,
    }
}

/// Send a report's alerts, answering each request from the script. Gives both streams and the requests.
fn sent(results: Vec<ScanResult>, settings: &AlertSettings, answers: &[(u16, &str)]) -> (String, String, Vec<Request>) {
    let asked = RefCell::new(Vec::new());
    let transport = |request: &Request| -> Result<Response, NetworkError> {
        let mut asked = asked.borrow_mut();
        let (status, body) = answers.get(asked.len()).copied().unwrap_or((200, ""));
        asked.push(request.clone());
        Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
    };
    let report = ScanReport { generated_at: String::new(), results, unused_allowlist_rules: Vec::new() };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    send_alerts(&report, &Alerting { settings, fetch: &transport }, &mut out, &mut err).unwrap();
    (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), asked.into_inner())
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
}

fn body(request: &Request) -> String {
    String::from_utf8(request.body.clone().unwrap_or_default()).unwrap()
}

#[test]
fn without_a_token_or_repository_the_counts_are_noted_and_nothing_is_sent() {
    let results = vec![result("~/a", vec![finding("confirmed")], None), result("~/b", vec![finding("heuristic")], None)];
    let (out, err, asked) = sent(results, &settings(false, false), &[]);
    assert_eq!(out, "Security alerts: 1 infected, 1 suspicious (no token/repo \u{2014} skipped GitHub issues).\n");
    assert_eq!((err.as_str(), asked.len()), ("", 0));
}

#[test]
fn an_infected_target_opens_one_labelled_issue_with_the_token_sent_to_the_api_alone() {
    let (out, err, asked) = sent(vec![result("~/a", vec![finding("confirmed")], None)], &settings(true, false), &[(200, r#"{"items": []}"#)]);
    assert_eq!((out.as_str(), err.as_str()), ("Security alerts processed: 1 infected, 0 suspicious, 0 clean.\n", ""));
    assert_eq!((asked[0].method.as_str(), asked[0].url.as_str(), asked[0].body.is_none()), ("GET", SEARCH, true));
    assert_eq!((asked[1].method.as_str(), asked[1].url.as_str()), ("POST", "https://api.github.com/repos/your-org/your-repo/issues"));
    let names: Vec<&str> = asked[1].headers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["Accept", "User-Agent", "Content-Type", "Authorization"]);
    assert_eq!(header(&asked[1], "Authorization"), Some(format!("Bearer {}", fake_token()).as_str()));
    assert!(asked.iter().all(|request| request.url.starts_with("https://api.github.com/") && !request.url.contains(&fake_token())));
    let sent_body = body(&asked[1]);
    assert!(sent_body.starts_with(r#"{"title": "[SECURITY] worm indicators in ~/a", "body": "StayAwakeBot Security Sentinel detected worm indicators in `~/a` (`local`).\n\n**Detected at:** 2026-12-15 12:00 UTC\n**Findings:** 1 (max severity: high)\n\n| Severity | Signature | Path |\n|----------|-----------|------|\n| high | `s\\|1` | `a.js:3` |\n\n"#), "{sent_body}");
    assert!(sent_body.ends_with(r#"\u00b7 https://saw-docs.ndevuspace.com/go/audit-a-machine/", "labels": ["stayawakebot-security"]}"#), "{sent_body}");
}

#[test]
fn an_open_issue_is_left_for_an_infected_target_and_closed_for_a_clean_one() {
    let open = r#"{"items": [{"title": "[SECURITY] worm indicators in ~/a", "number": 4}, {"title": "[SECURITY] worm indicators in ~/b", "number": 7}]}"#;
    let results = vec![result("~/a", vec![finding("confirmed")], None), result("~/b", Vec::new(), None)];
    let (out, _, asked) = sent(results, &settings(true, false), &[(200, open)]);
    assert_eq!(out, "Security alerts processed: 1 infected, 0 suspicious, 1 clean.\n");
    assert_eq!(asked.len(), 2);
    assert_eq!((asked[1].method.as_str(), asked[1].url.as_str()), ("PATCH", "https://api.github.com/repos/your-org/your-repo/issues/7"));
    assert_eq!(body(&asked[1]), r#"{"state": "closed"}"#);
}

#[test]
fn a_target_that_could_not_be_scanned_opens_and_closes_nothing() {
    let open = r#"{"items": [{"title": "[SECURITY] worm indicators in ~/a", "number": 4}]}"#;
    let (out, _, asked) = sent(vec![result("~/a", Vec::new(), Some("the deadline was reached"))], &settings(true, true), &[(200, open)]);
    assert_eq!(out, "Security alerts processed: 0 infected, 0 suspicious, 0 clean.\n");
    assert_eq!(asked.len(), 1);
}

#[test]
fn a_refused_call_is_named_on_standard_error_and_the_run_goes_on() {
    let (out, err, asked) = sent(vec![result("~/a", vec![finding("confirmed")], None)], &settings(true, false), &[(500, "boom"), (422, "{}")]);
    assert_eq!(err, "GitHub API error: 500 boom\nGitHub API error: 422 {}\n");
    assert_eq!(out, "Security alerts processed: 1 infected, 0 suspicious, 0 clean.\n");
    assert_eq!(asked.len(), 2);
}

#[test]
fn slack_gets_the_infected_and_the_suspicious_summaries_without_the_token() {
    let results = vec![result("~/a", vec![finding("confirmed")], None), result("~/b", vec![finding("heuristic")], None)];
    let (out, _, asked) = sent(results, &settings(false, true), &[(200, "ok"), (404, "no_service")]);
    assert_eq!(out, "Security alerts: 1 infected, 1 suspicious (no token/repo \u{2014} skipped GitHub issues).\nSlack send failed: HTTP Error 404: Not Found\n");
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|request| request.headers == [("Content-Type".to_string(), "application/json".to_string())] && request.timeout.as_secs() == 10));
    assert_eq!(body(&asked[0]), r##"{"text": "StayAwakeBot Security Sentinel", "attachments": [{"color": "#ff0000", "title": "\u26a0\ufe0f Worm indicators in 1 repo(s)", "text": "\u2022 ~/a \u2014 1 findings (high)", "footer": "StayAwakeBot Security Sentinel | 2026-12-15 12:00 UTC"}]}"##);
    assert_eq!(body(&asked[1]), r##"{"text": "StayAwakeBot Security Sentinel", "attachments": [{"color": "#dbab09", "title": "\ud83d\udfe1 1 repo(s) with items to review (not confirmed)", "text": "\u2022 ~/b \u2014 1 heuristic finding(s)", "footer": "StayAwakeBot Security Sentinel | 2026-12-15 12:00 UTC"}]}"##);
}

#[test]
fn the_settings_never_show_the_token_or_the_webhook() {
    let shown = format!("{:?}", settings(true, true));
    assert!(!shown.contains(&fake_token()) && !shown.contains("hooks.example.invalid"), "{shown}");
    assert_eq!(utc_stamp(&Now { utc_microseconds: NOW.utc_microseconds, local_offset_seconds: 3600 }), "2026-12-15 12:00 UTC");
}
