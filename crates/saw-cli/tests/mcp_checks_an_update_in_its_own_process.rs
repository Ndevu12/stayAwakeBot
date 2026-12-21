#![cfg(unix)]
//! `saw mcp` checks an agent's incoming update with saw's engine in its own process: it starts no
//! saw program, names the scan's verdict, and brings the update in.

mod support;

use std::path::Path;

use serde_json::{Value, json};

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use support::upstream::Upstream;

const SAW: &str = env!("CARGO_BIN_EXE_saw");

#[test]
fn a_fetched_update_is_checked_and_brought_in_with_no_saw_program_started() {
    let sandbox = Isolated::new("mcp-checks-in-its-own-process").unwrap();
    let upstream = Upstream::new(&sandbox);
    let arguments = json!({"repo": upstream.clone.to_string_lossy(), "tool": "git", "args": ["merge", "--ff-only", "origin/main"]});
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "saw_govern_update", "arguments": arguments}});
    let asker = FolderAsker {
        folder: upstream.clone.clone(),
        environment: upstream.variables().into_iter().collect(),
        input: Some(format!("{request}\n").into_bytes()),
        timeout: std::time::Duration::from_secs(300),
    };
    let done = asker.ask(&[SAW.to_string(), "mcp".to_string()]).expect("saw mcp ran and finished in time");
    let said = String::from_utf8_lossy(&done.stderr).into_owned();
    let reply: Value = serde_json::from_slice(done.stdout.trim_ascii()).unwrap_or_else(|_| panic!("{said}"));
    let texts: Vec<&str> = reply["result"]["content"].as_array().unwrap().iter().filter_map(|part| part["text"].as_str()).collect();
    assert_eq!(texts.first(), Some(&"clean"), "{texts:?} {said}");
    assert_eq!(reply["result"]["isError"], Value::Bool(false));
    assert!(upstream.arrived(), "the checked update was not brought in: {said}");
    assert!(!upstream.saw_was_started(), "saw mcp started the saw program SAW_BIN names");
    assert!(Path::new(&upstream.clone).join(".git").is_dir());
}
