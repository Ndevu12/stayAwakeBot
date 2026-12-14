//! Reads JSON from GitHub's REST API, as main's GitHub adapter asks for it.

use std::time::Duration;

use saw_platform::network::{NetworkError, Request, Response};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

/// GitHub's REST API.
pub const API: &str = "https://api.github.com";
const REQUEST_LIMIT: Duration = Duration::from_secs(15);

/// Sends one request and returns the answer: `saw_platform::network::fetch` in use, a fixture in a
/// test.
pub type Fetch<'a> = &'a dyn Fn(&Request) -> Result<Response, NetworkError>;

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
    let mut headers = vec![("Accept".to_string(), "application/vnd.github+json".to_string()), ("User-Agent".to_string(), "StayAwakeBot/1.0".to_string())];
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        headers.push(("Authorization".to_string(), format!("Bearer {token}")));
    }
    Request { method: "GET".into(), url: format!("{API}{path}"), headers, timeout: REQUEST_LIMIT, ..Request::default() }
}

/// Read an API path's JSON. Takes the fetch, the path and the token. Returns the value, null for an
/// empty answer, or none when the request failed, the server answered outside 2xx, or the answer is
/// not UTF-8 JSON.
pub fn read_json(fetch: Fetch<'_>, path: &str, token: Option<&str>) -> Option<Value> {
    let request = api_request(path, token);
    if !request.url.is_ascii() {
        return None;
    }
    let answer = fetch(&request).ok()?;
    if !(200..300).contains(&answer.status) {
        return None;
    }
    if answer.body.is_empty() {
        return Some(Value::Null);
    }
    loads(std::str::from_utf8(&answer.body).ok()?).ok()
}
