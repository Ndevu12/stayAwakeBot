//! Answers the questions `saw serve --stdio` reads, one JSON object a line: a scan, a scan of named
//! files, a verdict, a governed update and the machine's audit.

use std::io::{BufRead, Write};

use saw_utils::characters::is_space;
use saw_utils::json::document::Document;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::writing::{to_string, Style};

use super::session::{Answer, Session};
use super::verdicts::{field, truthy, NOT_VERIFIED};
use super::McpRun;

const ANSWERED: u8 = 0;
const NOT_WRITTEN: u8 = 2;
const NOT_VERIFIED_CODE: i64 = -32000;

fn object(fields: Vec<(&str, Document)>) -> Document {
    Document::Object(Ordered(fields.into_iter().map(|(name, value)| (name.to_string(), value)).collect()))
}

fn text(value: &str) -> Document {
    Document::String(value.to_string())
}

/// Read a field that holds text with at least one character.
fn named_text<'d>(params: &'d Document, name: &str) -> Option<&'d str> {
    match field(params, name) {
        Some(Document::String(value)) if !value.is_empty() => Some(value),
        _ => None,
    }
}

/// Read a field that holds a list of texts, none when it holds anything else.
fn texts(params: &Document, name: &str) -> Option<Vec<String>> {
    let Some(Document::Array(items)) = field(params, name) else { return None };
    items.iter().map(|item| if let Document::String(value) = item { Some(value.clone()) } else { None }).collect()
}

/// Answer one question by its method and parameters, not verified for one saw cannot answer.
fn answer(session: &mut Session, method: Option<&Document>, params: &Document) -> Answer {
    let Some(Document::String(method)) = method else { return Answer::missing() };
    match method.as_str() {
        "scan" | "verdict" => match named_text(params, "path") {
            Some(path) => session.scan_paths(&[path.to_string()]),
            None => Answer::missing(),
        },
        "scan_files" => match texts(params, "paths") {
            Some(paths) if !paths.is_empty() && paths.iter().all(|path| !path.is_empty()) => session.scan_paths(&paths),
            _ => Answer::missing(),
        },
        "govern" => match (named_text(params, "repo"), named_text(params, "tool"), texts(params, "args")) {
            (Some(repo), Some(tool @ ("gh" | "git")), Some(args)) => session.govern(repo, tool, &args),
            _ => Answer::missing(),
        },
        "audit" => session.audit(field(params, "again").is_some_and(truthy)),
        _ => Answer::missing(),
    }
}

/// Write the reply to one question: its result, or an error when saw could not verify it.
fn reply(id: Document, answered: Answer, release: &str) -> Document {
    if answered.verdict == NOT_VERIFIED && answered.document.is_none() {
        let data = object(vec![("release", text(release))]);
        let error = object(vec![("code", Document::Number(NOT_VERIFIED_CODE.into())), ("message", text(NOT_VERIFIED)), ("data", data)]);
        return object(vec![("jsonrpc", text("2.0")), ("id", id), ("error", error)]);
    }
    let mut result = vec![("verdict", text(&answered.verdict))];
    result.extend(answered.applied.map(|applied| ("applied", Document::Bool(applied))));
    result.extend(answered.document.map(|document| ("document", document)));
    result.push(("release", text(release)));
    object(vec![("jsonrpc", text("2.0")), ("id", id), ("result", object(result))])
}

/// Read one line's question and write the reply it gets.
fn replied(session: &mut Session, line: &[u8], release: &str) -> Document {
    let unreadable = || object(vec![("id", Document::Null), ("verdict", text(NOT_VERIFIED))]);
    match serde_json::from_slice::<Document>(line) {
        Ok(request @ Document::Object(_)) => {
            let params = match field(&request, "params") {
                Some(params @ Document::Object(_)) => params.clone(),
                _ => object(Vec::new()),
            };
            let answered = answer(session, field(&request, "method"), &params);
            reply(field(&request, "id").cloned().unwrap_or(Document::Null), answered, release)
        }
        _ => unreadable(),
    }
}

/// Answer each question on the input until it closes, one reply a line. Gives 0 when the input
/// closed and 2 when a reply could not be written.
pub fn answer_questions(needs: &McpRun, input: &mut dyn BufRead, output: &mut dyn Write) -> u8 {
    let mut session = Session::new(needs);
    let mut line = Vec::new();
    loop {
        line.clear();
        match input.read_until(b'\n', &mut line) {
            Ok(0) => return ANSWERED,
            Ok(_) => {}
            Err(_) => return NOT_WRITTEN,
        }
        if String::from_utf8_lossy(&line).chars().all(is_space) {
            continue;
        }
        let written = to_string(&replied(&mut session, &line, needs.release), Style::COMPACT)
            .ok()
            .and_then(|reply| output.write_all(format!("{reply}\n").as_bytes()).and_then(|()| output.flush()).ok());
        if written.is_none() {
            return NOT_WRITTEN;
        }
    }
}
