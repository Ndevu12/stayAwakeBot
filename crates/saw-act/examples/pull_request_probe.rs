//! Send a fix for a pull request against scripted GitHub answers and pushes, given in JSON lines, and
//! answer with every request it would send.

use std::cell::RefCell;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::time::Duration;

use saw_act::pull_request::{BranchPublisher, IssueRequest, ProposedChange, Submission, file_dedup_issue, open_fix_pull_requests_refusal, reconcile_partial_label, submit_change_pr};
use saw_platform::env::Environment;
use saw_platform::network::github::app_installation::{AppFailure, AppMinting, Rs256Signer};
use saw_platform::network::github::repository_installation::RepositoryInstallations;
use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};
use saw_platform::network::{NetworkError, Request, Response};
use serde_json::{Value, json};

/// Answers pushes from the script, keeping where each went.
struct ScriptedPublisher {
    pushes: RefCell<Vec<Value>>,
    pushed_to: RefCell<Vec<String>>,
    patch: Option<String>,
}

impl BranchPublisher for ScriptedPublisher {
    fn push(&self, slug: &str, _branch: &str) -> Result<(), String> {
        self.pushed_to.borrow_mut().push(slug.to_string());
        let mut pushes = self.pushes.borrow_mut();
        let next = if pushes.is_empty() { Value::Null } else { pushes.remove(0) };
        next.as_str().map_or(Ok(()), |said| Err(said.to_string()))
    }

    fn patch(&self, _branch: &str) -> Option<String> {
        self.patch.clone()
    }

    fn pause(&self, _wait: Duration) {}
}

/// One scripted answer: its status, body and headers.
type Scripted = (u16, String, Vec<(String, String)>);

/// Signs every message with the same bytes.
struct FixedSigner;

impl Rs256Signer for FixedSigner {
    fn sign(&self, _private_key_pem: &str, _message: &[u8]) -> Result<Vec<u8>, String> {
        Ok(b"signature".to_vec())
    }
}

/// Mint each repository's App token in turn through one run's installations.
fn app_tokens(value: &Value, fetch: saw_platform::network::Fetch<'_>) -> Value {
    let variables = [("GH_APP_ID", "12345"), ("GH_APP_PRIVATE_KEY", "fake-pem"), ("HOME", text(value, "patches_dir"))];
    let env = Environment::from_variables(variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect());
    let app = AppMinting { env: &env, fetch, signer: &FixedSigner, now_seconds: value["now"].as_i64().unwrap() };
    let installations = RepositoryInstallations::default();
    let minted = value["repos"].as_array().into_iter().flatten().map(|slug| match installations.token_for(&app, slug.as_str().unwrap()) {
        Ok(token) => json!(token),
        Err(AppFailure::Unavailable(why) | AppFailure::Unexpected(why)) => json!({"error": why}),
    });
    Value::Array(minted.collect())
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn kind_name(kind: SubmitKind) -> &'static str {
    match kind {
        SubmitKind::PullRequest => "pr",
        SubmitKind::PullRequestNotCreated => "pr-create-failed",
        SubmitKind::ForkPullRequest => "fork-pr",
        SubmitKind::ForkNotReady => "fork-not-ready",
        SubmitKind::ForkPullRequestNotCreated => "fork-pr-create-failed",
        SubmitKind::Floor => "floor",
    }
}

fn result_json(result: &SubmitResult) -> Value {
    json!({
        "kind": kind_name(result.kind), "number": result.number, "url": result.url, "fork_slug": result.fork_slug,
        "issue_note": result.issue_note, "push_reason": result.push_reason, "pr_reason": result.pr_reason,
        "patch_saved": result.patch_path.is_some(),
    })
}

fn answer(value: &Value) -> Value {
    let answers: Vec<Scripted> = value["answers"].as_array().into_iter().flatten().map(|it| {
        let headers = it[2].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), value.as_str().unwrap().to_string())).collect();
        (it[0].as_u64().unwrap() as u16, it[1].as_str().unwrap().to_string(), headers)
    }).collect();
    let sent = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let mut sent = sent.borrow_mut();
        let (status, body, answered_headers) = answers.get(sent.len()).cloned().unwrap_or((404, "{}".into(), Vec::new()));
        let headers: Vec<Value> = request.headers.iter().map(|(name, value)| json!([name.to_lowercase(), value])).collect();
        let body_sent = request.body.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        sent.push(json!({"method": request.method, "url": request.url, "headers": headers, "body": body_sent}));
        Ok(Response { status, headers: answered_headers, body: body.into_bytes() })
    };
    let pushes = value["pushes"].as_array().cloned().unwrap_or_default();
    let publisher = ScriptedPublisher { pushes: RefCell::new(pushes), pushed_to: RefCell::new(Vec::new()), patch: value["patch"].as_str().map(str::to_string) };
    let patches_dir = PathBuf::from(text(value, "patches_dir"));
    let token = value["token"].as_str();
    let submission = Submission { fetch: &fetch, publisher: &publisher, token, patches_dir: &patches_dir };
    let issue = value["issue"].as_object().map(|_| IssueRequest { title: text(&value["issue"], "title").into(), body: text(&value["issue"], "body").into(), label: text(&value["issue"], "label").into() });
    let slug = text(value, "slug");
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let result = if text(value, "ask") == "app_tokens" {
        app_tokens(value, &fetch)
    } else if text(value, "ask") == "preflight" {
        json!(open_fix_pull_requests_refusal(&fetch, token, &Environment::from_process()))
    } else if text(value, "ask") == "issue" {
        json!(file_dedup_issue(&fetch, owner, name, issue.as_ref().unwrap(), token))
    } else {
        let change = ProposedChange { slug, base: text(value, "base"), branch: text(value, "branch"), title: text(value, "title"), body: text(value, "body"), issue: issue.as_ref() };
        let result = submit_change_pr(&submission, &change);
        if let Some(number) = result.number.filter(|_| matches!(result.kind, SubmitKind::PullRequest | SubmitKind::ForkPullRequest)) {
            reconcile_partial_label(&fetch, owner, name, number as i64, value["partial"].as_bool().unwrap_or(false), token);
        }
        result_json(&result)
    };
    json!({"requests": sent.into_inner(), "pushed_to": publisher.pushed_to.into_inner(), "result": result})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&request));
    }
}
