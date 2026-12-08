//! JSON-RPC 2.0 messages, one per line: reading a line into a message and writing a reply.

use serde::Serialize;
use serde_json::{Map, Value};

/// A request's id.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Id {
    Number(i64),
    Text(String),
}

/// What one line holds.
#[derive(Debug, PartialEq)]
pub enum Message {
    Request { id: Id, method: String, params: Option<Map<String, Value>> },
    Notification,
    Response,
    Invalid,
    Unreadable,
}

/// Read one line. Takes the line. Returns the message it holds.
pub fn read(line: &[u8]) -> Message {
    let message = match serde_json::from_slice::<Value>(line) {
        Err(_) => return Message::Unreadable,
        Ok(Value::Object(message)) => message,
        Ok(_) => return Message::Invalid,
    };
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Message::Invalid;
    }
    let params = match message.get("params") {
        None | Some(Value::Null) => None,
        Some(Value::Object(params)) => Some(params.clone()),
        Some(_) => return Message::Invalid,
    };
    match (message.get("method"), message.get("id")) {
        (Some(Value::String(method)), Some(id)) => match id_of(id) {
            Some(id) => Message::Request { id, method: method.clone(), params },
            None => Message::Invalid,
        },
        (Some(Value::String(_)), None) => Message::Notification,
        (None, Some(_)) if message.contains_key("result") || message.contains_key("error") => Message::Response,
        _ => Message::Invalid,
    }
}

fn id_of(id: &Value) -> Option<Id> {
    match id {
        Value::String(text) => Some(Id::Text(text.clone())),
        Value::Number(number) => number.as_i64().map(Id::Number),
        _ => None,
    }
}

#[derive(Serialize)]
struct Success<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: &'a Id,
    result: T,
}

#[derive(Serialize)]
struct Failure<'a> {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a Id>,
    error: Error<'a>,
}

#[derive(Serialize)]
struct Error<'a> {
    code: i64,
    message: &'a str,
}

/// Write the reply that carries a result. Takes the request's id and the result. Returns the line.
pub fn result<T: Serialize>(id: &Id, result: T) -> String {
    serde_json::to_string(&Success { jsonrpc: "2.0", id, result }).unwrap_or_default()
}

/// Write the reply that carries an error. Takes the request's id, None for a message that has no
/// readable id, the code and the message. Returns the line.
pub fn error(id: Option<&Id>, code: i64, message: &str) -> String {
    serde_json::to_string(&Failure { jsonrpc: "2.0", id, error: Error { code, message } }).unwrap_or_default()
}

pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
