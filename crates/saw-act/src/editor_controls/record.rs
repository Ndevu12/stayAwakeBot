//! Keeps the record of each editor setting saw changed and the literal it held before.

use std::io;
use std::path::Path;

use saw_platform::files::{read_regular, Follow, ReadError};
use saw_platform::sandbox::write::{replace, AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads_nested_at_most;
use saw_utils::json::value_writing::dumps;
use saw_utils::read_error::ReadErrorKind;

use super::PassStopped;

const DEEPEST_NESTING: usize = 990;

fn text(word: &str) -> Value {
    Value::Text(word.into())
}

/// Read the changes the record holds, none for a record that cannot be read.
pub fn remembered(record: &Path) -> Result<Option<Vec<Value>>, PassStopped> {
    let bytes = match read_regular(record, u64::MAX, Follow::Links, None) {
        Ok(bytes) => bytes,
        Err(ReadError::Unreadable(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(Some(Vec::new())),
        Err(_) => return Ok(None),
    };
    let Ok(written) = String::from_utf8(bytes) else { return Ok(None) };
    let document = match loads_nested_at_most(&written.replace("\r\n", "\n").replace('\r', "\n"), DEEPEST_NESTING) {
        Ok(document) => document,
        Err(error) => match error.exception() {
            ReadErrorKind::JSONDecodeError | ReadErrorKind::UnicodeDecodeError | ReadErrorKind::ValueError => return Ok(None),
            other => return Err(PassStopped(format!("{other:?}"))),
        },
    };
    let Some(entries) = document.get("entries") else { return Ok(None) };
    let Some(entries) = entries.as_list() else { return Ok(None) };
    Ok(Some(entries.iter().filter(|entry| entry.as_map().is_some()).collect()))
}

/// Write the record holding exactly these changes, and tell whether it read back as written.
pub fn write_record(record: &Path, entries: Vec<Value>) -> bool {
    let document = Value::map(vec![(text("version"), Value::Integer(1)), (text("entries"), Value::list(entries))]);
    dumps(&document).is_some_and(|written| replace(record, written.as_bytes(), Mode::Set(0o600), AtALink::Refuse).is_ok())
}

/// Add each change the record does not already hold, and tell whether it was written.
pub fn remember(record: &Path, entries: Vec<Value>) -> Result<bool, PassStopped> {
    let Some(mut held) = remembered(record)? else { return Ok(false) };
    for entry in entries {
        if !held.iter().any(|kept| kept.same_value(&entry)) {
            held.push(entry);
        }
    }
    Ok(write_record(record, held))
}

/// Build the record of one change: the settings file, the key, the keys that lead to the value and
/// the literal it held before.
pub fn change(path: Value, key: &str, at: &[String], was: Option<&str>) -> Value {
    Value::map(vec![
        (text("path"), path),
        (text("key"), text(key)),
        (text("at"), Value::list(at.iter().map(|name| text(name)).collect())),
        (text("was"), was.map_or(Value::Null, text)),
    ])
}
