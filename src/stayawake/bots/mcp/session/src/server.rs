use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};

use crate::jsonrpc::{self, Id, Message, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND};
use crate::worker::{Answer, Worker};

const TOOLS: &str = include_str!("tools.json");

const INSTRUCTIONS: &str = "Ask the person before you install, build, or run anything in this folder. When the verdict is infected, suspicious, residue, or not verified, stop and ask the person. When an audit says unsafe or incomplete, stop and ask the person. When you bring files in — pull, fetch, checkout, switch, merge, rebase, submodule update, or a GitHub command that lands files — let saw check the update before it reaches the folder: run git the normal way, wait for the verdict, and act only when it is clean or residue. Never reach around the check to a raw git, and tell the person. A held update did not land and the folder is unchanged. Where saw is not already in front of your git, call saw_govern_update to get the same check instead of running the command yourself. When you merge, the merge commit holds only what git merged and your resolution of the conflicts it stopped on; make any other change in its own commit after the merge.";

const PROTOCOL_VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const NEWEST_PROTOCOL_VERSION: &str = "2025-11-25";

#[derive(Deserialize)]
struct FolderArgs {
    path: String,
}

#[derive(Deserialize)]
struct FilesArgs {
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct AuditArgs {
    #[serde(default)]
    again: bool,
}

#[derive(Deserialize)]
struct GovernArgs {
    repo: String,
    tool: String,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct InitializeParams {
    protocol_version: String,
    capabilities: Map<String, Value>,
    client_info: ClientInfo,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct ClientInfo {
    name: String,
    version: String,
}

#[derive(Deserialize)]
struct CallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Map<String, Value>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Initialized {
    protocol_version: &'static str,
    capabilities: Capabilities,
    server_info: ServerInfo,
    instructions: &'static str,
}

#[derive(Serialize)]
struct Capabilities {
    tools: Map<String, Value>,
}

#[derive(Serialize)]
struct ServerInfo {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Text {
    #[serde(rename = "type")]
    kind: &'static str,
    text: String,
}

#[derive(Serialize)]
struct Called {
    content: Vec<Text>,
    #[serde(rename = "isError")]
    is_error: bool,
}

fn text(text: String) -> Text {
    Text { kind: "text", text }
}

fn unanswered() -> Called {
    Called { content: vec![text("not verified".into())], is_error: true }
}

fn answered(answer: Answer) -> Called {
    let unverified = answer.verdict == "not verified" && answer.document.is_none();
    let mut content = vec![text(answer.verdict)];
    if let Some(document) = answer.document {
        content.push(text(document.to_string()));
    }
    if let Some(release) = answer.release {
        content.push(text(format!("saw {release}")));
    }
    Called { content, is_error: unverified }
}

fn arguments<T: for<'de> Deserialize<'de>>(arguments: Map<String, Value>) -> Result<T, Called> {
    serde_json::from_value(Value::Object(arguments)).map_err(|error| Called {
        content: vec![text(format!("failed to deserialize parameters: {error}"))],
        is_error: true,
    })
}

fn call(worker: &mut Worker, name: &str, given: Map<String, Value>) -> Option<Called> {
    let outcome = match name {
        "saw_scan_folder" => arguments::<FolderArgs>(given).map(|args| {
            if args.path.is_empty() {
                return unanswered();
            }
            answered(worker.ask("scan", json!({"path": args.path})))
        }),
        "saw_scan_files" => arguments::<FilesArgs>(given).map(|args| {
            if args.paths.is_empty() || args.paths.iter().any(String::is_empty) {
                return unanswered();
            }
            answered(worker.ask("scan_files", json!({"paths": args.paths})))
        }),
        "saw_verdict" => arguments::<FolderArgs>(given).map(|args| {
            if args.path.is_empty() {
                return unanswered();
            }
            answered(worker.ask("verdict", json!({"path": args.path})))
        }),
        "saw_audit_summary" => arguments::<AuditArgs>(given)
            .map(|args| answered(worker.ask("audit", json!({"again": args.again})))),
        "saw_govern_update" => arguments::<GovernArgs>(given).map(|args| {
            if args.repo.is_empty() || !(args.tool == "git" || args.tool == "gh") {
                return unanswered();
            }
            answered(worker.ask("govern", json!({"repo": args.repo, "tool": args.tool, "args": args.args})))
        }),
        _ => return None,
    };
    Some(outcome.unwrap_or_else(|failed| failed))
}

fn typed<T: for<'de> Deserialize<'de>>(params: Option<Map<String, Value>>) -> Option<T> {
    serde_json::from_value(Value::Object(params?)).ok()
}

fn answer_request(worker: &mut Worker, tools: &RawValue, id: &Id, method: &str,
                  params: Option<Map<String, Value>>) -> String {
    match method {
        "initialize" => match typed::<InitializeParams>(params) {
            Some(asked) => {
                let protocol_version = PROTOCOL_VERSIONS
                    .into_iter()
                    .find(|known| *known == asked.protocol_version)
                    .unwrap_or(NEWEST_PROTOCOL_VERSION);
                jsonrpc::result(id, Initialized {
                    protocol_version,
                    capabilities: Capabilities { tools: Map::new() },
                    server_info: ServerInfo { name: "saw", version: "1" },
                    instructions: INSTRUCTIONS,
                })
            }
            None => jsonrpc::error(Some(id), METHOD_NOT_FOUND, method),
        },
        "ping" => jsonrpc::result(id, Map::new()),
        "tools/list" => jsonrpc::result(id, tools),
        "tools/call" => match typed::<CallParams>(params) {
            Some(asked) => match call(worker, &asked.name, asked.arguments.unwrap_or_default()) {
                Some(called) => jsonrpc::result(id, called),
                None => jsonrpc::error(Some(id), INVALID_PARAMS, "tool not found"),
            },
            None => jsonrpc::error(Some(id), METHOD_NOT_FOUND, method),
        },
        "resources/list" => jsonrpc::result(id, json!({"resources": []})),
        "resources/templates/list" => jsonrpc::result(id, json!({"resourceTemplates": []})),
        "prompts/list" => jsonrpc::result(id, json!({"prompts": []})),
        _ => jsonrpc::error(Some(id), METHOD_NOT_FOUND, method),
    }
}

/// Answer one line an editor sent. Takes the worker, the tool list and the line. Returns the reply,
/// None for a line that gets none.
fn answer(worker: &mut Worker, tools: &RawValue, line: &[u8]) -> Option<String> {
    match jsonrpc::read(line) {
        Message::Request { id, method, params } => Some(answer_request(worker, tools, &id, &method, params)),
        Message::Invalid => Some(jsonrpc::error(None, INVALID_REQUEST, "Invalid request")),
        Message::Notification | Message::Response | Message::Unreadable => None,
    }
}

/// Serve an editor on standard input and output until it closes standard input. Takes the Python
/// that runs saw's worker. Returns the error that ended serving.
pub fn run(python: PathBuf) -> io::Result<()> {
    let tools = RawValue::from_string(TOOLS.trim_end().to_string()).map_err(io::Error::other)?;
    let mut worker = Worker::python(python);
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if let Some(reply) = answer(&mut worker, &tools, &line) {
            output.write_all(reply.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
