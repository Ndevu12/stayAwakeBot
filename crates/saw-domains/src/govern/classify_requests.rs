//! The requests `saw govern classify --serve` reads, one per line, each answered exactly as
//! `saw govern classify --json` answers that command run in the request's environment.

use std::collections::HashMap;
use std::path::Path;

use super::classify::classify;
use saw_model::documents::govern::GovernDocument;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

use super::classify_document::{document, reason_only, written, TOOLS};

const NOT_AN_OBJECT: &str = "a request is a JSON object with tool, repo, argv and environment";
const NOT_A_FULL_PATH: &str = "repo must name the folder the command runs in by its full path";
const ARGUMENTS_NOT_TEXT: &str = "argv must list the command's arguments, without the program name, as text";
const ENVIRONMENT_NOT_TEXT: &str = "environment must map each variable the command runs with to its value as text";
const BAD_VARIABLE_NAME: &str = "an environment variable's name is empty or holds =";
const HOLDS_NUL: &str = "a request holds a NUL character, which no command line or environment carries";

/// One command to classify: the tool, the folder it runs in, its arguments and its environment.
struct Request {
    tool: String,
    repo: String,
    argv: Vec<String>,
    environment: HashMap<String, String>,
}

/// Answer one request line: the classify document, or one with the reason the request was not
/// answered, carrying the request's `id` when it has one, written on one line.
pub fn answered(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    let raw = match loads(&text) {
        Ok(raw) => raw,
        Err(error) => return written(&reason_only(&format!("the request is not JSON: {error}"))),
    };
    let answer = match read_request(&raw) {
        Ok(request) => document(&classify(&request.repo, &request.tool, &request.argv, &request.environment)),
        Err(reason) => reason_only(reason),
    };
    echoing_id(&answer, &raw)
}

/// Read a parsed request line, or say why it cannot be answered.
fn read_request(raw: &Value) -> Result<Request, &'static str> {
    if !matches!(raw, Value::Map(_)) {
        return Err(NOT_AN_OBJECT);
    }
    let tool = raw.get("tool").and_then(|tool| tool.as_text().map(String::from)).filter(|tool| TOOLS.contains(&tool.as_str()));
    let Some(tool) = tool else { return Err(tools_named()) };
    let repo = raw.get("repo").and_then(|repo| repo.as_text().map(String::from)).filter(|repo| Path::new(repo).is_absolute());
    let Some(repo) = repo else { return Err(NOT_A_FULL_PATH) };
    let argv = raw.get("argv").and_then(|argv| texts(&argv)).ok_or(ARGUMENTS_NOT_TEXT)?;
    let environment = raw.get("environment").and_then(|given| text_pairs(&given)).ok_or(ENVIRONMENT_NOT_TEXT)?;
    if environment.iter().any(|(name, _)| name.is_empty() || name.contains('=')) {
        return Err(BAD_VARIABLE_NAME);
    }
    let every = std::iter::once(&repo).chain(&argv).chain(environment.iter().flat_map(|(name, value)| [name, value]));
    if every.into_iter().any(|text| text.contains('\0')) {
        return Err(HOLDS_NUL);
    }
    Ok(Request { tool, repo, argv, environment: environment.into_iter().collect() })
}

/// Name the tools a request may name.
fn tools_named() -> &'static str {
    "tool must be one of: gh, git"
}

/// Read a list of texts, None for any other value.
fn texts(given: &Value) -> Option<Vec<String>> {
    given.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect()
}

/// Read a map of texts to texts in order, None for any other value.
fn text_pairs(given: &Value) -> Option<Vec<(String, String)>> {
    given.as_map()?.iter().map(|(name, value)| Some((name.as_text()?.to_string(), value.as_text()?.to_string()))).collect()
}

/// Write the answer with the request's `id`, when it has one, right after the schema version.
fn echoing_id(answer: &GovernDocument, raw: &Value) -> String {
    let text = written(answer);
    let id = matches!(raw, Value::Map(_)).then(|| raw.get("id")).flatten().and_then(|id| dumps(&id));
    let Some(id) = id else { return text };
    match text.split_once(", ") {
        Some((version, rest)) => format!("{version}, \"id\": {id}, {rest}"),
        None => text,
    }
}
