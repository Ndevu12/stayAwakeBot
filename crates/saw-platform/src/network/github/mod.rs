//! Reads GitHub's REST API as main's GitHub adapter does: the same addresses, headers and timeout,
//! and the same cause named when a read fails.

pub mod account;
pub mod activity;
pub mod app_callback;
pub mod app_file;
pub mod app_installation;
pub mod app_manifest;
pub mod app_register;
pub mod app_settings;
pub mod branch_protection;
pub mod compared;
pub mod contents;
pub mod issues;
pub mod minted_permissions;
pub mod pulls;
pub mod releases;
pub mod repositories;
pub mod repository_installation;
pub mod rewrite_authority;
pub mod sign_in;
pub mod signing_keys;
pub mod slug;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;
use saw_utils::safe_text::plain;

use super::{Request, Response};

/// GitHub's REST API.
pub const API: &str = "https://api.github.com";
const REQUEST_LIMIT: Duration = Duration::from_secs(15);

pub use super::Fetch;

/// Why a read of GitHub's API got no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadCause {
    NotFound,
    Unauthorized,
    Forbidden,
    RateLimited,
    Network,
    HttpError,
}

impl ReadCause {
    /// Name the cause as main names it. Returns the name.
    pub fn as_str(self) -> &'static str {
        match self {
            ReadCause::NotFound => "not_found",
            ReadCause::Unauthorized => "unauthorized",
            ReadCause::Forbidden => "forbidden",
            ReadCause::RateLimited => "rate_limited",
            ReadCause::Network => "network",
            ReadCause::HttpError => "http_error",
        }
    }
}

impl ReadCause {
    /// Say why a file or setting was not read, as `could not be read: <this>` reads.
    pub fn in_words(self) -> &'static str {
        match self {
            ReadCause::NotFound => "GitHub did not return it",
            ReadCause::Unauthorized => "GitHub did not accept the sign-in",
            ReadCause::Forbidden => "your sign-in has no access to it",
            ReadCause::RateLimited => "GitHub's rate limit is reached",
            ReadCause::Network => "GitHub could not be reached",
            ReadCause::HttpError => "GitHub answered with an error",
        }
    }
}

/// A failed read: its cause, the seconds to wait when GitHub's quota is spent, the status GitHub
/// answered with, and what it said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFailure {
    pub cause: ReadCause,
    pub retry_after: Option<i64>,
    pub status: Option<u16>,
    pub detail: String,
}

impl ReadFailure {
    /// Build a failure with no status. Takes the cause and what went wrong. Returns the failure.
    pub fn new(cause: ReadCause, detail: &str) -> ReadFailure {
        ReadFailure { cause, retry_after: None, status: None, detail: detail.to_string() }
    }

    /// Give the message GitHub's answer carries.
    pub fn message(&self) -> Option<String> {
        loads(&self.detail).ok()?.get("message")?.as_text().map(String::from)
    }
}

/// Quote a path part the way `urllib.parse.quote` does, keeping `/`. Takes the text. Returns
/// it with every other byte outside letters, digits and `_.-~` written as `%XX`.
pub fn quoted_path(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"_.-~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Build a GET request for an API path, with main's headers. Takes the path, with its leading
/// slash, and the token. Returns the request.
pub fn api_request(path: &str, token: Option<&str>) -> Request {
    api_call("GET", path, token)
}

/// Build a request for an API path, with main's headers and no body. Takes the method, the path,
/// with its leading slash, and the token. Returns the request.
pub fn api_call(method: &str, path: &str, token: Option<&str>) -> Request {
    let mut headers = vec![("Accept".to_string(), "application/vnd.github+json".to_string()), ("User-Agent".to_string(), "StayAwakeBot/1.0".to_string())];
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        headers.push(("Authorization".to_string(), format!("Bearer {token}")));
    }
    Request { method: method.into(), url: format!("{API}{path}"), headers, timeout: REQUEST_LIMIT, ..Request::default() }
}

/// Read a whole number as Python's `int` reads text: blanks around it, an optional sign, and
/// single underscores between digits. Takes the text. Returns the number, or none.
fn python_int(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    let digits = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
    let well_formed = !digits.is_empty()
        && digits.split('_').all(|run| !run.is_empty() && run.bytes().all(|byte| byte.is_ascii_digit()));
    well_formed.then(|| trimmed.replace('_', "").parse().ok()).flatten()
}

/// What GitHub says when it holds back a sign-in that asks too much at once.
const SPENT_FOR_NOW: &str = "rate limit";

/// Name why GitHub refused a read. Takes the answer. Returns the failure: a spent quota on a 403
/// is rate limiting, with the seconds until it resets.
pub(super) fn refused(answer: &Response) -> ReadFailure {
    let detail = String::from_utf8_lossy(&answer.body).into_owned();
    let failure = |cause| ReadFailure { cause, retry_after: None, status: Some(answer.status), detail: detail.clone() };
    match answer.status {
        404 => failure(ReadCause::NotFound),
        401 => failure(ReadCause::Unauthorized),
        403 if answer.header("x-ratelimit-remaining") == Some("0") => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs() as i64);
            let reset = answer.header("x-ratelimit-reset").filter(|reset| !reset.is_empty());
            let retry_after = reset.and_then(python_int).map(|reset| (reset - now).max(0));
            ReadFailure { retry_after, ..failure(ReadCause::RateLimited) }
        }
        403 | 429 if detail.contains(SPENT_FOR_NOW) => failure(ReadCause::RateLimited),
        403 => failure(ReadCause::Forbidden),
        _ => failure(ReadCause::HttpError),
    }
}

/// Read an API path's JSON. Takes the fetch, the path and the token. Returns the value, null for an
/// empty answer, or the failure: `network` when no answer came or it is not UTF-8 JSON.
pub fn read(fetch: Fetch<'_>, path: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    send(fetch, "GET", path, token)
}

/// Send a request with no body to an API path and read its JSON. Takes the fetch, the method, the
/// path and the token. Returns the value, null for an empty answer, or the failure, as `read` does.
pub fn send(fetch: Fetch<'_>, method: &str, path: &str, token: Option<&str>) -> Result<Value, ReadFailure> {
    answered(fetch, &api_call(method, path, token))
}

/// Send a JSON body to an API path and read its JSON answer, failures named as `read` names them.
/// The body goes with a JSON content type, ahead of the token.
pub fn send_json(fetch: Fetch<'_>, method: &str, path: &str, token: Option<&str>, body: &Value) -> Result<Value, ReadFailure> {
    let written = dumps(body).ok_or_else(|| ReadFailure::new(ReadCause::Network, "the body is not JSON"))?;
    let mut request = api_call(method, path, token);
    request.headers.insert(2, ("Content-Type".to_string(), "application/json".to_string()));
    request.body = Some(written.into_bytes());
    answered(fetch, &request)
}

/// Send a built request and read its JSON answer, failures named as `read` names them.
fn answered(fetch: Fetch<'_>, request: &Request) -> Result<Value, ReadFailure> {
    if !request.url.is_ascii() {
        return Err(ReadFailure::new(ReadCause::Network, "the address is not ASCII"));
    }
    let answer = fetch(request).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))?;
    if !(200..300).contains(&answer.status) {
        return Err(refused(&answer));
    }
    if answer.body.is_empty() {
        return Ok(Value::Null);
    }
    let text = std::str::from_utf8(&answer.body).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))?;
    loads(text).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))
}

/// Read an API path's JSON when only the value matters. Takes the fetch, the path and the token.
/// Returns the value, null for an empty answer, or none when the read failed.
pub fn read_json(fetch: Fetch<'_>, path: &str, token: Option<&str>) -> Option<Value> {
    read(fetch, path, token).ok()
}

/// The most characters shown of what GitHub answered.
const ANSWER_LIMIT: usize = 4096;

/// Word a failed call for the error stream, what GitHub answered made safe for a line.
pub fn failure_line(failure: &ReadFailure) -> String {
    let detail = plain(&SurrogateText::from(failure.detail.as_str()), ANSWER_LIMIT);
    match failure.status {
        Some(status) => format!("GitHub API error: {status} {detail}"),
        None => format!("GitHub API request failed: {detail}"),
    }
}
