//! Records and reads `saw harden`'s acknowledgement that the code the watcher found was dealt with.

use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;

use super::record::{is_count, is_epoch, is_time, read_state, write_state};

/// What the watcher's record held when a `saw harden` run started: the record's name, how many
/// returns it had counted, and when the current streak of code that could not be stopped began.
#[derive(Debug, Clone, PartialEq)]
pub struct Counted {
    pub epoch: String,
    pub returns: i64,
    pub not_stopped: Option<Value>,
}

/// Find where `saw harden` records what it dealt with. Takes the shared folder. Returns the path.
pub fn acknowledgement_path(shared_folder: &Path) -> PathBuf {
    shared_folder.join("watch-acknowledged.json")
}

/// Read the last acknowledgement `saw harden` recorded. Takes its path. Returns what it dealt with,
/// or none for a missing or malformed one.
pub fn load_acknowledgement(path: &Path) -> Option<Counted> {
    let data = read_state(path).filter(|data| data.as_map().is_some())?;
    let epoch = data.get("epoch").filter(is_epoch)?;
    let Some(Value::Integer(returns)) = data.get("through").filter(is_count) else { return None };
    Some(Counted { epoch: epoch.as_text()?.to_string(), returns, not_stopped: data.get("not_stopped").filter(is_time) })
}

/// Say what a watcher's record holds for `saw harden` to deal with, none where it names no record.
pub fn counted_so_far(record: &Value) -> Option<Counted> {
    let epoch = record.get("epoch").filter(is_epoch)?;
    let returns = match record.get("returns_seen") {
        Some(Value::Integer(count)) => count,
        _ => 0,
    };
    Some(Counted { epoch: epoch.as_text()?.to_string(), returns, not_stopped: record.get("not_stopped") })
}

/// Record that a `saw harden` run dealt with what the watcher had counted when it started, telling
/// whether it was written.
pub fn acknowledge(counted: &Counted, path: &Path) -> bool {
    let mut entries = vec![(Value::Text("epoch".into()), Value::Text(counted.epoch.clone())), (Value::Text("through".into()), Value::Integer(counted.returns))];
    if let Some(since) = &counted.not_stopped {
        entries.push((Value::Text("not_stopped".into()), since.clone()));
    }
    write_state(path, &Value::map(entries))
}
