//! Answers the probe's questions about the git hooks on the surface.

use std::path::{Path, PathBuf};

use saw_domains::host::autorun::surface::git_hooks::git_hook_entries;
use saw_git::hook_scripts::saw_command;
use serde_json::{json, Value};

use crate::entries::found_json;

/// Answer a question about git hooks. Takes the question's name and the request. Returns the
/// answer, or none for a question it does not know.
pub fn answer(ask: &str, request: &Value) -> Option<Value> {
    match ask {
        "git_hook_entries" => {
            let dirs: Vec<PathBuf> = request["dirs"].as_array()?.iter().filter_map(Value::as_str).map(PathBuf::from).collect();
            let exec_bit = request["exec_bit_meaningful"].as_bool().unwrap_or(true);
            let mut unread = Vec::new();
            let found = git_hook_entries(&dirs, &|_: &Path| exec_bit, &mut unread);
            Some(match found {
                Ok(entries) => found_json(&entries, &unread),
                Err(error) => json!({"error": format!("{error:?}")}),
            })
        }
        "saw_command" => Some(json!(saw_command(request["text"].as_str().unwrap_or("")).ok().flatten())),
        _ => None,
    }
}
