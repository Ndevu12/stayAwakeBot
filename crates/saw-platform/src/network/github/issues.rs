//! Finds, opens, edits, comments on and closes a repository's issues through GitHub's REST API.

use saw_utils::data_value::Value;

use super::{read, send_json, Fetch, ReadCause, ReadFailure};

/// Search a repository's open issues that carry a label. Gives the search's answer or the failure.
pub fn search_open_issues(fetch: Fetch<'_>, owner: &str, repo: &str, label: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let query = form_quoted(&format!("repo:{owner}/{repo} label:{label} state:open"));
    read(fetch, &format!("/search/issues?q={query}"), token)
}

/// Open an issue in a repository with a title, a body and labels. Gives the new issue or the failure.
pub fn open_issue(fetch: Fetch<'_>, owner: &str, repo: &str, title: &str, body: &str, labels: &[&str], token: Option<&str>) -> Result<Value, ReadFailure> {
    let labels = Value::list(labels.iter().copied().map(Value::plain_text).collect());
    let fields = Value::map(vec![(Value::plain_text("title"), Value::plain_text(title)), (Value::plain_text("body"), Value::plain_text(body)), (Value::plain_text("labels"), labels)]);
    send_json(fetch, "POST", &format!("/repos/{owner}/{repo}/issues"), token, &fields)
}

/// Close a repository's issue, named by the number written in its address. Gives the issue or the failure.
pub fn close_issue(fetch: Fetch<'_>, owner: &str, repo: &str, number: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let fields = Value::map(vec![(Value::plain_text("state"), Value::plain_text("closed"))]);
    send_json(fetch, "PATCH", &format!("/repos/{owner}/{repo}/issues/{number}"), token, &fields)
}

/// The status GitHub answers with for a repository whose issues are switched off.
const SWITCHED_OFF: u16 = 410;

/// List a repository's open issues that carry a label, pull requests left out, none where issues are switched off.
pub fn list_open_issues(fetch: Fetch<'_>, owner: &str, repo: &str, label: &str, token: Option<&str>) -> Result<Vec<Value>, ReadFailure> {
    let path = format!("/repos/{owner}/{repo}/issues?state=open&per_page=100&labels={label}");
    let answer = match read(fetch, &path, token) {
        Err(failure) if failure.status == Some(SWITCHED_OFF) => return Ok(Vec::new()),
        answer => answer?,
    };
    let Value::List(items) = answer else { return Err(ReadFailure::new(ReadCause::HttpError, "GitHub did not return a list of issues")) };
    Ok(items.iter().filter(|item| item.as_map().is_some() && item.get("pull_request").is_none()).collect())
}

/// Change an issue's fields, each a name and its text, the issue named by the number written in its
/// address. Gives the issue or the failure.
pub fn update_issue(fetch: Fetch<'_>, owner: &str, repo: &str, number: &str, fields: &[(&str, &str)], token: Option<&str>) -> Result<Value, ReadFailure> {
    let fields = Value::map(fields.iter().map(|(name, value)| (Value::plain_text(name), Value::plain_text(value))).collect());
    send_json(fetch, "PATCH", &format!("/repos/{owner}/{repo}/issues/{number}"), token, &fields)
}

/// Comment on an issue named by the number written in its address. Gives the comment or the failure.
pub fn add_issue_comment(fetch: Fetch<'_>, owner: &str, repo: &str, number: &str, body: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let fields = Value::map(vec![(Value::plain_text("body"), Value::plain_text(body))]);
    send_json(fetch, "POST", &format!("/repos/{owner}/{repo}/issues/{number}/comments"), token, &fields)
}

/// Write text for an address's query: a space as `+`, and each byte past letters, digits and `_.-~`
/// as `%XX`.
pub fn form_quoted(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b' ' => out.push('+'),
            byte if byte.is_ascii_alphanumeric() || b"_.-~".contains(&byte) => out.push(char::from(byte)),
            byte => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
