//! Finds, opens and closes a repository's issues through GitHub's REST API.

use saw_utils::data_value::Value;

use super::{read, send_json, Fetch, ReadFailure};

/// Search a repository's open issues that carry a label. Gives the search's answer or the failure.
pub fn search_open_issues(fetch: Fetch<'_>, owner: &str, repo: &str, label: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let query = form_quoted(&format!("repo:{owner}/{repo} label:{label} state:open"));
    read(fetch, &format!("/search/issues?q={query}"), token)
}

/// Open an issue in a repository with a title, a body and labels. Gives the new issue or the failure.
pub fn open_issue(fetch: Fetch<'_>, owner: &str, repo: &str, title: &str, body: &str, labels: &[&str], token: Option<&str>) -> Result<Value, ReadFailure> {
    let labels = Value::list(labels.iter().copied().map(text).collect());
    let fields = Value::map(vec![(text("title"), text(title)), (text("body"), text(body)), (text("labels"), labels)]);
    send_json(fetch, "POST", &format!("/repos/{owner}/{repo}/issues"), token, &fields)
}

/// Close a repository's issue, named by the number written in its address. Gives the issue or the failure.
pub fn close_issue(fetch: Fetch<'_>, owner: &str, repo: &str, number: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let fields = Value::map(vec![(text("state"), text("closed"))]);
    send_json(fetch, "PATCH", &format!("/repos/{owner}/{repo}/issues/{number}"), token, &fields)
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

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}
