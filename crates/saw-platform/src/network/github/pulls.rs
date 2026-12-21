//! Lists, opens and labels a repository's pull requests, and forks it, through GitHub's REST API.

use saw_utils::data_value::Value;

use super::{Fetch, ReadFailure, read, send, send_json};

/// Name a JSON field and its value.
fn field(name: &str, value: Value) -> (Value, Value) {
    (Value::plain_text(name), value)
}

/// Write a label for an address's path, every byte past letters, digits and `_.-~` as `%XX`.
fn path_quoted(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"_.-~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// List a repository's open pull requests whose head is a branch of an account. Gives the list or the failure.
pub fn open_pulls(fetch: Fetch<'_>, owner: &str, repo: &str, head_owner: &str, head_branch: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    read(fetch, &format!("/repos/{owner}/{repo}/pulls?state=open&head={head_owner}:{head_branch}"), token)
}

/// Open a pull request from a head onto a base, with a title and a body. Gives the pull request or the failure.
#[allow(clippy::too_many_arguments)]
pub fn create_pull(fetch: Fetch<'_>, owner: &str, repo: &str, title: &str, head: &str, base: &str, body: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    let fields = vec![
        field("title", Value::plain_text(title)),
        field("head", Value::plain_text(head)),
        field("base", Value::plain_text(base)),
        field("body", Value::plain_text(body)),
    ];
    send_json(fetch, "POST", &format!("/repos/{owner}/{repo}/pulls"), token, &Value::map(fields))
}

/// Add labels to an issue or pull request, GitHub making any that are new. Gives the labels or the failure.
pub fn add_labels(fetch: Fetch<'_>, owner: &str, repo: &str, number: i64, labels: &[&str], token: Option<&str>) -> Result<Value, ReadFailure> {
    let labels = Value::list(labels.iter().copied().map(Value::plain_text).collect());
    send_json(fetch, "POST", &format!("/repos/{owner}/{repo}/issues/{number}/labels"), token, &Value::map(vec![field("labels", labels)]))
}

/// Take one label off an issue or pull request. Gives what is left or the failure.
pub fn remove_label(fetch: Fetch<'_>, owner: &str, repo: &str, number: i64, label: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    send(fetch, "DELETE", &format!("/repos/{owner}/{repo}/issues/{number}/labels/{}", path_quoted(label)), token)
}

/// Read the account a token belongs to. Gives the account or the failure.
pub fn authenticated_user(fetch: Fetch<'_>, token: Option<&str>) -> Result<Value, ReadFailure> {
    read(fetch, "/user", token)
}

/// Fork a repository under the token's account, the fork made in the background. Gives the fork or the failure.
pub fn create_fork(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    send(fetch, "POST", &format!("/repos/{owner}/{repo}/forks"), token)
}

/// Read a repository. Gives it or the failure.
pub fn repository(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    read(fetch, &format!("/repos/{owner}/{repo}"), token)
}

/// Close a pull request. Gives the pull request or the failure.
pub fn close_pull(fetch: Fetch<'_>, owner: &str, repo: &str, number: i64, token: Option<&str>) -> Result<Value, ReadFailure> {
    send_json(fetch, "PATCH", &format!("/repos/{owner}/{repo}/pulls/{number}"), token, &Value::map(vec![field("state", Value::plain_text("closed"))]))
}
