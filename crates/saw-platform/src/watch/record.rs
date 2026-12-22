//! Reads the watcher's record: event counts and times, kept where the scheduled watcher and the
//! user's own commands both find it.

use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

use crate::account::{account_by_uid, acting_for, Via};
use crate::env::Environment;
use crate::files::{read_regular, Follow};
use crate::sandbox::stores::Stores;

pub const MOST_BYTES: u64 = 64 << 10;
pub const MOST_COUNT: i64 = 1_000_000_000;
const TIME_FIELDS: [&str; 8] =
    ["last_good", "unacknowledged", "not_stopped", "saved", "undelivered", "urgent_at", "backoff_until", "watching_since"];
const COUNT_FIELDS: [&str; 3] = ["failures", "returns_seen", "backoff"];
const FLAG_FIELDS: [&str; 1] = ["window_reopened"];
const MOST_KINDS_KEPT: usize = 32;
const MOST_DAY_POINTS: usize = 16;
const MOST_EPOCH_DIGITS: usize = 32;
const MOST_KIND_LETTERS: usize = 32;

/// Find the folder the scheduled watcher and the user's own commands share. Takes the environment.
/// Returns the folder.
pub fn shared_folder(env: &Environment) -> PathBuf {
    shared_folder_with_home(env, home_of_this_account(env))
}

/// Find the folder the scheduled watcher and the user's own commands share: under the home of the
/// account saw acts for when privilege was raised, else under this account's own home. Takes the
/// environment and the home of the account saw runs as. Returns the folder.
pub fn shared_folder_with_home(env: &Environment, own_home: PathBuf) -> PathBuf {
    let acting = acting_for(env).filter(|operator| operator.via == Via::Raised).map(|operator| operator.home);
    Stores::new(env).watch_shared(&acting.unwrap_or(own_home))
}

/// Find the home folder of the account saw runs as. Takes the environment. Returns the account
/// database's home, or the environment's.
pub fn home_of_this_account(env: &Environment) -> PathBuf {
    #[cfg(unix)]
    if let Some(account) = account_by_uid(crate::account::user_id()) {
        return account.home;
    }
    #[cfg(not(unix))]
    let _ = account_by_uid;
    env.home()
}

/// Find where the watcher keeps its record. Takes the shared folder. Returns the path.
pub fn record_path(shared_folder: &Path) -> PathBuf {
    shared_folder.join("watch-events.json")
}

/// Read one of the watcher's state files without following a link or waiting on anything that is
/// not a file. Takes the path. Returns the parsed content, or none.
pub fn read_state(path: &Path) -> Option<Value> {
    let raw = read_regular(path, MOST_BYTES, Follow::NoLinks, None).ok()?;
    loads(std::str::from_utf8(&raw).ok()?).ok()
}

/// Read the watcher's record. Takes its path. Returns the record with every field of the wrong
/// shape dropped, empty for a missing or unreadable one.
pub fn load(path: &Path) -> Value {
    well_formed(read_state(path).as_ref())
}

/// What reading the watcher's record gave.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordRead {
    /// The record, empty when there is none yet.
    Kept(Value),
    /// A record is there and could not be read or is not a record.
    Unreadable,
}

/// Read the watcher's record, telling a record that is not there from one that could not be read.
pub fn read_record(path: &Path) -> RecordRead {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RecordRead::Kept(well_formed(None)),
        _ => match read_state(path) {
            Some(read) if read.as_map().is_some() => RecordRead::Kept(well_formed(Some(&read))),
            _ => RecordRead::Unreadable,
        },
    }
}

/// Keep the fields of a record that have the expected type, in main's order. Takes what was read.
/// Returns the kept fields in a mapping.
pub fn well_formed(data: Option<&Value>) -> Value {
    let Some(data) = data.filter(|data| data.as_map().is_some()) else { return Value::map(Vec::new()) };
    let named = |name: &str| Value::Text(name.to_string());
    let mut kept = Vec::new();
    kept.extend(TIME_FIELDS.iter().filter_map(|name| Some((named(name), data.get(name).filter(is_time)?))));
    kept.extend(COUNT_FIELDS.iter().filter_map(|name| Some((named(name), data.get(name).filter(is_count)?))));
    kept.extend(FLAG_FIELDS.iter().filter(|name| data.get(name) == Some(Value::Bool(true))).map(|name| (named(name), Value::Bool(true))));
    if let Some(epoch) = data.get("epoch").filter(is_epoch) {
        kept.push((named("epoch"), epoch));
    }
    if let Some(day) = data.get("daily_for").and_then(|day| day.to_surrogate_text()) {
        let points: Vec<u32> = day.code_points().into_iter().take(MOST_DAY_POINTS).collect();
        kept.push((named("daily_for"), Value::text(SurrogateText::from_code_points(points))));
    }
    let wanted: [(&str, fn(&Value) -> bool); 3] = [("since", is_count), ("told", is_time), ("pending", |value| *value == Value::Bool(true))];
    for (name, wanted) in wanted {
        let Some(held) = data.get(name) else { continue };
        let Some(entries) = held.as_map() else { continue };
        let entries = entries.iter().take(MOST_KINDS_KEPT).filter(|(kind, value)| kind.as_text().is_some_and(is_kind_name) && wanted(value)).collect();
        kept.push((named(name), Value::map(entries)));
    }
    Value::map(kept)
}

/// Tell whether a value is a usable timestamp: a number, not a bool, that a float holds finite.
/// Takes the value. Returns the answer.
pub fn is_time(value: &Value) -> bool {
    match value {
        Value::Integer(_) => true,
        Value::UnboundedInteger(number) => number.to_f64().is_some_and(f64::is_finite),
        Value::Float(number) => number.is_finite(),
        _ => false,
    }
}

/// Read a timestamp in the float main computes with. Takes the value. Returns it, or none for a
/// value that is not a usable timestamp.
pub fn time_seconds(value: &Value) -> Option<f64> {
    match value {
        Value::Integer(number) => Some(*number as f64),
        Value::UnboundedInteger(number) => number.to_f64().filter(|seconds| seconds.is_finite()),
        Value::Float(number) => Some(*number).filter(|seconds| seconds.is_finite()),
        _ => None,
    }
}

/// Tell whether two timestamps are equal as Python compares numbers, an integer and a float by
/// exact value. Takes them. Returns the answer.
pub fn same_time(first: &Value, second: &Value) -> bool {
    match (first, second) {
        (Value::Float(a), Value::Float(b)) => a == b,
        (Value::Float(float), whole) | (whole, Value::Float(float)) => {
            float.fract() == 0.0 && saw_utils::numbers::UnboundedInt::from_whole_float(*float).is_some_and(|exact| Value::integer(exact) == *whole)
        }
        (a, b) => a == b,
    }
}

/// Tell whether a value names a record: one to thirty-two lowercase hex digits. Takes the value.
/// Returns the answer.
pub fn is_epoch(value: &Value) -> bool {
    value.as_text().is_some_and(|text| (1..=MOST_EPOCH_DIGITS).contains(&text.len()) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

/// Tell whether a value is a usable count: a whole number, not a bool, from zero to the most kept.
/// Takes the value. Returns the answer.
pub fn is_count(value: &Value) -> bool {
    matches!(value, Value::Integer(count) if (0..=MOST_COUNT).contains(count))
}

/// Tell whether text names a kind of event: a lowercase letter, then up to thirty-one lowercase
/// letters and hyphens. Takes the text. Returns the answer.
fn is_kind_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.len() <= MOST_KIND_LETTERS
        && bytes[1..].iter().all(|byte| byte.is_ascii_lowercase() || *byte == b'-')
}

/// Write one of the watcher's state files privately in one step and through no link, telling whether
/// it was written. Root writes under no folder another account owns.
pub fn write_state(path: &Path, data: &Value) -> bool {
    if owned_by_another_account(path) {
        return false;
    }
    let Some(text) = saw_utils::json::value_writing::dumps_with_sorted_keys(data) else { return false };
    crate::sandbox::write::replace(path, text.as_bytes(), crate::sandbox::write::Mode::Set(0o600), crate::sandbox::write::AtALink::Refuse).is_ok()
}

/// Tell whether root would be writing under a folder another account owns, or one it cannot read.
#[cfg(unix)]
pub fn owned_by_another_account(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if crate::account::effective_user_id() != 0 {
        return false;
    }
    let mut folder = path.parent().unwrap_or(path).to_path_buf();
    while std::fs::symlink_metadata(&folder).is_err() {
        match folder.parent() {
            Some(parent) if parent != folder => folder = parent.to_path_buf(),
            _ => break,
        }
    }
    std::fs::symlink_metadata(&folder).map_or(true, |found| found.uid() != 0)
}

/// Tell whether root would be writing under a folder another account owns: never off Unix.
#[cfg(not(unix))]
pub fn owned_by_another_account(_path: &Path) -> bool {
    false
}
