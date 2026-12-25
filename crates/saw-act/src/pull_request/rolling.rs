//! Keeps one rolling pull request per fix branch, its partial label in step, and one open issue per
//! label when no fix can be opened.

use saw_model::fix_report::submit_result::PARTIAL_LABEL;
use saw_platform::network::Fetch;
use saw_platform::network::github::issues::{list_open_issues, open_issue, update_issue};
use saw_platform::network::github::pulls::{add_labels, create_pull, open_pulls, remove_label};
use saw_platform::network::github::{ReadCause, ReadFailure, failure_line};
use saw_utils::data_value::Value;

/// The issue a fix files when it cannot open a pull request, its label also naming a duplicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub title: String,
    pub body: String,
    pub label: String,
}

/// A pull request opened or updated: its number, address, and whether it already existed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollingPull {
    pub number: i64,
    pub url: String,
    pub updated: bool,
}

/// Write a failed call's line to the error stream, then give the failure back.
pub(crate) fn reported<T>(answer: Result<T, ReadFailure>) -> Result<T, ReadFailure> {
    if let Err(failure) = &answer {
        eprintln!("{}", failure_line(failure));
    }
    answer
}

/// Read a field holding a whole number.
pub(crate) fn number_in(value: &Value, key: &str) -> Option<i64> {
    match value.get(key)? {
        Value::Integer(number) if number != 0 => Some(number),
        _ => None,
    }
}

/// Read a field holding text, empty when missing.
fn text_in(value: &Value, key: &str) -> String {
    value.get(key).and_then(|found| found.as_text().map(str::to_string)).unwrap_or_default()
}

/// Update the open pull request from a head branch, or open one. A cross-fork head names the fork's
/// account. Gives the pull request or GitHub's refusal.
#[allow(clippy::too_many_arguments)]
pub fn open_or_update_pr(fetch: Fetch<'_>, owner: &str, name: &str, head_owner: Option<&str>, head_branch: &str, base: &str, title: &str, body: &str, token: Option<&str>) -> Result<RollingPull, ReadFailure> {
    let listed = reported(open_pulls(fetch, owner, name, head_owner.unwrap_or(owner), head_branch, token));
    let first = listed.ok().and_then(|list| list.as_list().and_then(|items| items.iter().next()));
    if let Some(open) = first.filter(|open| open.as_map().is_some()) {
        let number = number_in(&open, "number").unwrap_or_default();
        let _ = reported(update_issue(fetch, owner, name, &number.to_string(), &[("title", title), ("body", body)], token));
        return Ok(RollingPull { number, url: text_in(&open, "html_url"), updated: true });
    }
    let head = head_owner.map_or_else(|| head_branch.to_string(), |fork| format!("{fork}:{head_branch}"));
    let created = reported(create_pull(fetch, owner, name, title, &head, base, body, token))?;
    let Some(number) = number_in(&created, "number") else {
        return Err(ReadFailure::new(ReadCause::HttpError, "GitHub did not return the pull request"));
    };
    Ok(RollingPull { number, url: text_in(&created, "html_url"), updated: false })
}

/// Add the partial label to a pull request, or take it off, to match whether the fix is partial.
pub fn reconcile_partial_label(fetch: Fetch<'_>, owner: &str, name: &str, number: i64, partial: bool, token: Option<&str>) {
    let _ = if partial { add_labels(fetch, owner, name, number, &[PARTIAL_LABEL], token) } else { remove_label(fetch, owner, name, number, PARTIAL_LABEL, token) };
}

/// File the issue unless an open one already carries its label. Gives the outcome to embed in a
/// line, or none when no issue could be opened.
pub fn file_dedup_issue(fetch: Fetch<'_>, owner: &str, name: &str, issue: &IssueRequest, token: Option<&str>) -> Option<String> {
    if let Some(existing) = list_open_issues(fetch, owner, name, &issue.label, token).unwrap_or_default().first() {
        let number = existing.get("number").map_or_else(|| "None".to_string(), |found| number_text(&found));
        return Some(format!("an open issue already tracks this (#{number})"));
    }
    let created = open_issue(fetch, owner, name, &issue.title, &issue.body, &[issue.label.as_str()], token).ok()?;
    let number = number_in(&created, "number")?;
    Some(format!("opened issue #{number} ({})", text_in(&created, "html_url")))
}

/// Write a JSON number or text, `None` for null.
fn number_text(value: &Value) -> String {
    match value {
        Value::Integer(number) => number.to_string(),
        Value::Text(text) => text.clone(),
        Value::Null => "None".into(),
        _ => String::new(),
    }
}
