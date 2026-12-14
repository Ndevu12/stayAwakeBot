//! Writes autorun entries and unread places in the JSON compared with main.

use saw_domains::host::autorun::entry::AutorunEntry;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{json, Value};

/// Write one entry with its key and digest. Takes the entry. Returns the JSON.
pub fn entry_json(entry: &AutorunEntry) -> Value {
    json!({
        "location": entry.location, "path": entry.key().with_surrogates_replaced(), "argv": entry.argv, "body": entry.body,
        "shell_lines": entry.shell_lines, "argv_is_exact": entry.argv_is_exact, "persistence": texts(&entry.persistence),
        "script": entry.script, "shared": entry.shared, "notes": entry.notes, "digest": entry.digest(),
    })
}

/// Write entries and unread places. Takes them. Returns the JSON.
pub fn found_json(entries: &[AutorunEntry], unread: &[SurrogateText]) -> Value {
    json!({"entries": entries.iter().map(entry_json).collect::<Vec<_>>(), "unread": texts(unread)})
}

/// Write surrogate texts as JSON strings, each surrogate replaced. Takes them. Returns the strings.
pub fn texts(items: &[SurrogateText]) -> Vec<String> {
    items.iter().map(SurrogateText::with_surrogates_replaced).collect()
}
