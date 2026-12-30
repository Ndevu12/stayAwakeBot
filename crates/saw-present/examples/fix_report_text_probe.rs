//! Render the fix's report text for requests given as JSON lines.

use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_model::fix_report::amend_outcome::{AmendOutcome, BranchResult, OutcomeError, Reason, amended, refused};
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::submit_result::{AppliedChange, ReviewItem, SubmitKind, SubmitResult};
use saw_present::fix_report::amend_line::{names_that_fit, render_amend_line};
use saw_present::fix_report::issue_body::issue_spec;
use saw_present::fix_report::pr_body::{PrBodyParts, pr_body};
use saw_present::fix_report::review_lines::{computed_review_lines, manual_review_lines, suspicious_review_lines};
use saw_present::fix_report::submit_text::{passed_over_lines, render_submit};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value, json};

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value, key: &str) -> Vec<String> {
    value[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
}

fn optional(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(String::from)
}

fn reason(value: &Value) -> Reason {
    let mut reason = Reason::with(Cause::named(&text(value, "cause")).expect("a known cause"), &text(value, "detail"), &text(value, "subjects"));
    reason.said = text(value, "said");
    reason
}

fn reasons(value: &Value, key: &str) -> Vec<Reason> {
    value[key].as_array().into_iter().flatten().map(reason).collect()
}

fn branch(value: &Value) -> BranchResult {
    BranchResult { name: text(value, "name"), force_updated: value["force_updated"].as_bool().unwrap_or(false), reason: value.get("reason").filter(|it| !it.is_null()).map(reason) }
}

fn outcome(request: &Value) -> Result<AmendOutcome, OutcomeError> {
    let repository = text(request, "repository");
    let built = if text(request, "build") == "refused" {
        Ok(refused(&repository, Reason::with(Cause::named(&text(request, "cause")).unwrap(), &text(request, "detail"), &text(request, "subjects")), &text(request, "recovery"), reasons(request, "also")))
    } else {
        let branches = request["branches"].as_array().into_iter().flatten().map(branch).collect();
        amended(&repository, &text(request, "commit"), branches, reasons(request, "reasons"), texts(request, "removed"), &text(request, "recovery"))
    }?;
    let built = if request.get("checkout").is_some() { built.with_checkout(texts(request, "checkout"), request["settled"].as_bool().unwrap_or(true)) } else { built };
    Ok(built.with_reasons(reasons(request, "more_reasons")))
}

fn finding(value: &Value) -> Finding {
    let severity = match text(value, "severity").as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "critical" => Severity::Critical,
        _ => Severity::High,
    };
    let confidence = if text(value, "confidence") == "confirmed" { Confidence::Confirmed } else { Confidence::Heuristic };
    Finding {
        signature_id: text(value, "signature_id"), category: String::new(), severity, path: SurrogateText::Text(text(value, "path")), description: String::new(),
        remediation: Remediation::Manual, line: value["line"].as_u64(), evidence: None, vector: None, confidence, related_paths: Vec::new(), payload_paths: Vec::new(),
        commit_sha: None, refs: Vec::new(), composed_evidence: false, advisory_only: false, fix_advice: None, fixed_version: None,
        dependency_state: optional(value, "dependency_state"), fix_command: optional(value, "fix_command"), package: optional(value, "package"), package_name: None,
        reference: None, also_reads: Vec::new(), went_in: None, pre_existing: None, outside_checked_out_history: false, matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    }
}

fn findings(request: &Value, key: &str) -> Vec<Finding> {
    request[key].as_array().into_iter().flatten().map(finding).collect()
}

fn items(request: &Value, key: &str) -> Vec<ReviewItem> {
    let item = |value: &Value| ReviewItem { path: text(value, "path"), line: value["line"].as_u64(), signature_id: text(value, "signature_id"), reason: text(value, "reason"), action: text(value, "action") };
    request[key].as_array().into_iter().flatten().map(item).collect()
}

fn submit(request: &Value) -> Value {
    let kind = match text(request, "kind").as_str() {
        "pr" => SubmitKind::PullRequest,
        "pr-create-failed" => SubmitKind::PullRequestNotCreated,
        "fork-pr" => SubmitKind::ForkPullRequest,
        "fork-not-ready" => SubmitKind::ForkNotReady,
        "fork-pr-create-failed" => SubmitKind::ForkPullRequestNotCreated,
        _ => SubmitKind::Floor,
    };
    let mut result = SubmitResult::of(kind);
    result.updated = text(request, "action") == "updated";
    result.number = request["number"].as_u64();
    result.url = text(request, "url");
    result.fork_slug = optional(request, "fork_slug");
    result.patch_path = optional(request, "patch_path").map(PathBuf::from);
    result.issue_note = optional(request, "issue_note");
    result.push_reason = optional(request, "push_reason");
    result.pr_reason = optional(request, "pr_reason");
    json!(render_submit(&result, &text(request, "slug"), &text(request, "base"), request["partial"].as_bool().unwrap_or(false), &text(request, "branch")))
}

fn answer(request: &Value) -> Value {
    let limit = request["limit"].as_u64().unwrap_or(20) as usize;
    match text(request, "ask").as_str() {
        "amend_line" => match outcome(request) {
            Ok(outcome) => json!({"line": render_amend_line(&outcome), "needs_review": outcome.needs_review(), "completed": outcome.completed}),
            Err(_) => json!({"error": true}),
        },
        "names_that_fit" => json!(names_that_fit(&texts(request, "names"), limit)),
        "manual" => json!(manual_review_lines(&items(request, "items"), limit)),
        "computed" => json!(computed_review_lines(&items(request, "items"), limit)),
        "suspicious" => json!(suspicious_review_lines(&findings(request, "findings"), limit)),
        "submit" => submit(request),
        "passed_over" => json!(passed_over_lines(&text(request, "slug"), &text(request, "base"), &text(request, "branch"), &texts(request, "passed"))),
        "pr_body" => {
            let changes: Vec<AppliedChange> = request["changes"].as_array().into_iter().flatten().map(|it| AppliedChange { action: text(it, "action"), path: text(it, "path") }).collect();
            let (computed, manual) = (items(request, "computed"), items(request, "manual"));
            let (suspicious, found, advisories) = (findings(request, "suspicious"), findings(request, "findings"), findings(request, "advisories"));
            let base = text(request, "base");
            let parts = PrBodyParts { computed: &computed, suspicious: &suspicious, manual: &manual, findings: &found, advisories: &advisories, base: &base, left_out: &[] };
            json!(pr_body(&text(request, "slug"), &changes, &parts))
        }
        "issue" => {
            let spec = issue_spec(&text(request, "owner"), &text(request, "name"), &findings(request, "findings"));
            json!({"title": spec.title, "body": spec.body, "label": spec.label})
        }
        other => json!({"unknown": other}),
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&request));
    }
}
