//! Writes autorun entries and unread places in the JSON compared with main.

use saw_domains::host::autorun::entry::AutorunEntry;
use serde_json::{json, Value};

/// Write one entry with its key and digest. Takes the entry. Returns the JSON.
pub fn entry_json(entry: &AutorunEntry) -> Value {
    json!({
        "location": entry.location, "path": entry.key().with_surrogates_replaced(), "argv": entry.argv, "body": entry.body,
        "shell_lines": entry.shell_lines, "argv_is_exact": entry.argv_is_exact, "persistence": entry.persistence,
        "script": entry.script, "shared": entry.shared, "notes": entry.notes, "digest": entry.digest(),
    })
}

/// Write entries and unread places. Takes them. Returns the JSON.
pub fn found_json(entries: &[AutorunEntry], unread: &[String]) -> Value {
    json!({"entries": entries.iter().map(entry_json).collect::<Vec<_>>(), "unread": unread})
}
