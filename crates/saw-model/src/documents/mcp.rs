//! The replies `saw mcp` writes to an editor's agent: the greeting and the result of a tool call.

use serde::Serialize;
use serde_json::{Map, Value};

/// What saw answers an `initialize` request with.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Initialized {
    pub protocol_version: String,
    pub capabilities: Capabilities,
    pub server_info: ServerInfo,
    pub instructions: String,
}

/// What saw offers an agent: its tools.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Capabilities {
    pub tools: Map<String, Value>,
}

/// The name and version saw gives itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

/// One piece of text in a tool's result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Text {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl Text {
    /// Hold a piece of text.
    pub fn new(text: String) -> Text {
        Text { kind: "text".into(), text }
    }
}

/// What a tool call gave: its texts, and whether the answer is not verified.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolCalled {
    pub content: Vec<Text>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}
