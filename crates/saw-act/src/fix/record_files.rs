//! Where amend keeps its state for one repository, and how a state file is read and written.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::sandbox::write::{AtALink, Mode, replace};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};
use serde::Serialize;

/// The format every state file is written in.
pub(crate) const FORMAT: i64 = 1;

/// The largest state file read.
const MAX_RECORD_BYTES: u64 = 8 * 1024 * 1024;

/// The layout of a state file: one space per level, keys in order, every character past ASCII
/// escaped.
const STATE_STYLE: Style = Style { indent: Some(1), compact_separators: false, ensure_ascii: true };

/// Find saw's own folder for one repository's amend runs.
pub fn state_dir(env: &Environment, slug: &str) -> PathBuf {
    let safe: String = slug.chars().map(|ch| if ch.is_alphanumeric() || "-._".contains(ch) { ch } else { '-' }).collect();
    let safe = if safe.is_empty() { "repository".to_string() } else { safe };
    env.xdg_state_home().join("saw").join("amend").join(safe)
}

/// Tell whether a value is a full object id: 40 or 64 lowercase hex digits.
pub(crate) fn is_object_id(value: &Value) -> bool {
    value.as_text().is_some_and(|text| matches!(text.len(), 40 | 64) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

/// Read a value as text, its lone surrogates kept.
pub(crate) fn text(value: Option<Value>) -> Option<SurrogateText> {
    value.and_then(|value| value.to_surrogate_text())
}

/// Read a list of text, its lone surrogates kept.
pub(crate) fn texts(value: Option<Value>) -> Option<Vec<SurrogateText>> {
    value?.as_list()?.iter().map(|item| item.to_surrogate_text()).collect()
}

/// Read a list of object ids.
pub(crate) fn object_ids(value: Option<Value>) -> Option<Vec<String>> {
    let items = value?.as_list()?.clone();
    items.iter().map(|item| is_object_id(&item).then(|| item.as_text().unwrap_or_default().to_string())).collect()
}

/// Tell whether a state document is in the format this module writes, `true` and `1.0` equal 1 as
/// main compares them.
pub(crate) fn in_our_format(document: &Value) -> bool {
    match document.get("format") {
        Some(Value::Integer(number)) => number == FORMAT,
        Some(Value::Bool(flag)) => flag && FORMAT == 1,
        Some(Value::Float(number)) => number == FORMAT as f64,
        _ => false,
    }
}

/// Read one state file, following links.
pub(crate) fn read_document(source: &Path) -> Option<Value> {
    if fs::metadata(source).ok()?.len() > MAX_RECORD_BYTES {
        return None;
    }
    let bytes = fs::read(source).ok()?;
    loads(std::str::from_utf8(&bytes).ok()?).ok()
}

/// Write a state file in one step, refusing a link at its name.
pub(crate) fn write_document<T: Serialize>(target: &Path, document: &T) -> bool {
    let Ok(body) = to_string(document, STATE_STYLE) else { return false };
    write_bytes(target, body.as_bytes())
}

/// Write bytes to a state file in one step, refusing a link at its name.
pub(crate) fn write_bytes(target: &Path, bytes: &[u8]) -> bool {
    replace(target, bytes, Mode::Set(0o600), AtALink::Refuse).is_ok()
}

/// List the record files of every run kept for a repository, in name order.
pub(crate) fn records_below(root: &Path, name: &str) -> Option<Vec<PathBuf>> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut found = Vec::new();
    for entry in entries {
        let candidate = entry.ok()?.path().join(name);
        if fs::symlink_metadata(&candidate).is_ok() {
            found.push(candidate);
        }
    }
    found.sort();
    Some(found)
}
