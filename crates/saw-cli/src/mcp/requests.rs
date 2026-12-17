//! Answers each request line an editor sends: the greeting, the tool list, a tool call and the
//! lists saw keeps empty.

use std::io::{self, BufRead, Write};

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};

use saw_model::documents::mcp::{Capabilities, Initialized, ServerInfo};

use super::jsonrpc::{self, Id, Message, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND};
use super::session::Session;
use super::tool_calls::call;
use super::McpRun;

const TOOLS: &str = include_str!("tools.json");

/// What saw tells every agent that connects.
const INSTRUCTIONS: &str = include_str!("../../../../agent-guidance/governed-git/mcp-instructions.txt");

const PROTOCOL_VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const NEWEST_PROTOCOL_VERSION: &str = "2025-11-25";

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

fn typed<T: for<'de> Deserialize<'de>>(params: Option<Map<String, Value>>) -> Option<T> {
    serde_json::from_value(Value::Object(params?)).ok()
}

fn greeting(asked: &InitializeParams) -> Initialized {
    let protocol_version = PROTOCOL_VERSIONS.into_iter().find(|known| *known == asked.protocol_version).unwrap_or(NEWEST_PROTOCOL_VERSION);
    Initialized {
        protocol_version: protocol_version.into(),
        capabilities: Capabilities { tools: Map::new() },
        server_info: ServerInfo { name: "saw".into(), version: "1".into() },
        instructions: INSTRUCTIONS.trim_end().into(),
    }
}

fn answer_request(session: &mut Session, tools: &RawValue, id: &Id, method: &str, params: Option<Map<String, Value>>) -> String {
    match method {
        "initialize" => match typed::<InitializeParams>(params) {
            Some(asked) => jsonrpc::result(id, greeting(&asked)),
            None => jsonrpc::error(Some(id), METHOD_NOT_FOUND, method),
        },
        "ping" => jsonrpc::result(id, Map::new()),
        "tools/list" => jsonrpc::result(id, tools),
        "tools/call" => match typed::<CallParams>(params) {
            Some(asked) => match call(session, &asked.name, asked.arguments.unwrap_or_default()) {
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

/// Answer one line an editor sent, none for a line that gets no reply.
fn answer(session: &mut Session, tools: &RawValue, line: &[u8]) -> Option<String> {
    match jsonrpc::read(line) {
        Message::Request { id, method, params } => Some(answer_request(session, tools, &id, &method, params)),
        Message::Invalid => Some(jsonrpc::error(None, INVALID_REQUEST, "Invalid request")),
        Message::Notification | Message::Response | Message::Unreadable => None,
    }
}

/// Answer an editor on these streams until it closes the input, giving the error that ended it.
pub fn serve(needs: &McpRun, input: &mut dyn BufRead, output: &mut dyn Write) -> io::Result<()> {
    let tools = RawValue::from_string(TOOLS.trim_end().to_string()).map_err(io::Error::other)?;
    let mut session = Session::new(needs);
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if let Some(reply) = answer(&mut session, &tools, &line) {
            output.write_all(reply.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
