//! Posts a message to a Slack incoming webhook.

use std::time::Duration;

use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;

use super::{Fetch, Request};

const POST_LIMIT: Duration = Duration::from_secs(10);

/// Post a JSON message to a webhook. Gives the answer's text, or what went wrong: a refused post as
/// `HTTP Error <status>: <reason>`.
pub fn post(fetch: Fetch<'_>, webhook: &str, message: &Value) -> Result<String, String> {
    let body = dumps(message).ok_or_else(|| "the message is not JSON".to_string())?;
    let request = Request {
        method: "POST".into(),
        url: webhook.to_string(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: Some(body.into_bytes()),
        timeout: POST_LIMIT,
        ..Request::default()
    };
    let answer = fetch(&request).map_err(|error| error.to_string())?;
    if (200..300).contains(&answer.status) {
        Ok(String::from_utf8_lossy(&answer.body).into_owned())
    } else {
        Err(format!("HTTP Error {}: {}", answer.status, reason_phrase(answer.status)))
    }
}

/// Name a status the way HTTP's standard reason phrases name it, empty for one without a phrase.
pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}
