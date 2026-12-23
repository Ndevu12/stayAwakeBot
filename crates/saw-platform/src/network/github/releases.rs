//! Reads a repository's latest release and the commit a ref names, asking again without the token
//! when the signed-in read gives nothing.

use saw_utils::data_value::Value;

use super::{read_json, Fetch};

/// Read a path's JSON object with the token, then without it when that gives no object.
fn object_at(fetch: Fetch<'_>, path: &str, token: Option<&str>) -> Option<Value> {
    let object = |token| read_json(fetch, path, token).filter(|answer| answer.as_map().is_some());
    match object(token) {
        None if token.is_some_and(|token| !token.is_empty()) => object(None),
        found => found,
    }
}

/// Read a repository's latest published release, none when it cannot be read.
pub fn latest_release(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Option<Value> {
    object_at(fetch, &format!("/repos/{owner}/{repo}/releases/latest"), token)
}

/// Read the commit a ref like `refs/tags/<tag>` names, an annotated tag followed to its commit.
pub fn ref_commit_sha(fetch: Fetch<'_>, owner: &str, repo: &str, git_ref: &str, token: Option<&str>) -> Option<String> {
    let commit = object_at(fetch, &format!("/repos/{owner}/{repo}/commits/{git_ref}"), token)?;
    commit.get("sha").and_then(|sha| sha.as_text().map(String::from))
}
