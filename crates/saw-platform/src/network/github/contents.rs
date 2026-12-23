//! Reads a repository's folders and files through GitHub's contents API, as main does.

use saw_utils::data_value::Value;
use saw_utils::encodings::base64::decode_base64;

use super::{quoted_path, read, Fetch, ReadCause, ReadFailure};

/// List a folder of a repository, or give the failure: `not_found` also when the path names no folder.
pub fn read_dir(fetch: Fetch<'_>, owner: &str, repo: &str, path: &str, token: Option<&str>) -> Result<Vec<Value>, ReadFailure> {
    match read_contents(fetch, owner, repo, path, token)? {
        Value::List(entries) => Ok(entries.iter().collect()),
        entry if entry.get("type").is_some() => Err(ReadFailure::new(ReadCause::NotFound, "")),
        _ => Err(ReadFailure::new(ReadCause::HttpError, "GitHub did not return a folder")),
    }
}

/// Read what a repository holds at a path.
fn read_contents(fetch: Fetch<'_>, owner: &str, repo: &str, path: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    read(fetch, &format!("/repos/{owner}/{repo}/contents/{}", quoted_path(path)), token)
}

/// Decode the text of a contents answer. Takes the answer. Returns the text with undecodable bytes
/// replaced, `http_error` when its base64 does not decode, or `not_found` when it holds no
/// base64 content.
fn decoded_text(answer: &Value) -> Result<String, ReadFailure> {
    let encoded = answer.as_map().and_then(|_| (answer.get("encoding") == Some(Value::Text("base64".into()))).then(|| answer.get("content")).flatten());
    let content = match encoded {
        Some(Value::Text(content)) => content,
        Some(Value::TextWithSurrogates(_)) => return Err(ReadFailure::new(ReadCause::HttpError, "undecodable content")),
        _ => return Err(ReadFailure::new(ReadCause::NotFound, "")),
    };
    if !content.is_ascii() {
        return Err(ReadFailure::new(ReadCause::HttpError, "undecodable content"));
    }
    let bytes = decode_base64(content.as_bytes()).map_err(|_| ReadFailure::new(ReadCause::HttpError, "undecodable content"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read a repository file's text. Takes the fetch, the owner, the repository, the file's path and
/// the token. Returns the text decoded as UTF-8 with undecodable bytes replaced, or the failure.
pub fn read_file(fetch: Fetch<'_>, owner: &str, repo: &str, path: &str, token: Option<&str>) -> Result<String, ReadFailure> {
    decoded_text(&read_contents(fetch, owner, repo, path, token)?)
}
