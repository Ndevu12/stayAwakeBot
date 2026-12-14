//! Reads and writes the baseline file: its versions, its integrity stamp over the canonical JSON of
//! what it holds, and the records each row must be.

use std::io::ErrorKind;
use std::path::Path;

use saw_platform::clock;
use saw_platform::files::{read_regular, Follow, ReadError};
use saw_platform::sandbox::write::{replace, AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;
use saw_utils::local_time::{iso_text, Now};
use sha2::{Digest, Sha256};

use super::super::entry::{is_location, AutorunEntry, DirectoryListing};
use super::next_state::next_state;
use super::{Baseline, BaselineStatus, BaselineStore, Seen};

/// The version of the baseline format written.
pub const VERSION: i64 = 2;
const MAX_BASELINE_BYTES: u64 = 1 << 30;

/// Read the baseline. Takes the store. Returns it with its status: absent, corrupt, tampered or
/// loaded.
pub fn load_baseline(store: &BaselineStore) -> Baseline {
    if store.ephemeral {
        return Baseline::with_status(BaselineStatus::Absent);
    }
    let raw = match read_regular(&store.path, MAX_BASELINE_BYTES, Follow::Links, None) {
        Ok(raw) => raw,
        Err(ReadError::Unreadable(error)) if error.kind() == ErrorKind::NotFound => return Baseline::with_status(BaselineStatus::Absent),
        Err(_) => return Baseline::with_status(BaselineStatus::Corrupt),
    };
    let Ok(text) = String::from_utf8(raw) else { return Baseline::with_status(BaselineStatus::Corrupt) };
    let Some(data) = loads(&text).ok().map(|value| deduplicated(&value)) else { return Baseline::with_status(BaselineStatus::Corrupt) };
    if data.as_map().is_none() {
        return Baseline::with_status(BaselineStatus::Corrupt);
    }
    let entries = data.get("entries").unwrap_or(Value::Null);
    let removed = data.get("removed").unwrap_or_else(|| Value::map(Vec::new()));
    let (Some(entry_map), Some(removed_map)) = (entries.as_map(), removed.as_map()) else {
        return Baseline::with_status(BaselineStatus::Corrupt);
    };
    let version = data.get("version").unwrap_or(Value::Null);
    let stamp = data.get("self_hash").unwrap_or(Value::Null);
    if number_equals(&version, 1) {
        return restored_from_version_1(&entries, &stamp);
    }
    let Some(expected) = self_hash(&entries, &removed) else { return Baseline::with_status(BaselineStatus::Corrupt) };
    if !number_equals(&version, VERSION) || stamp.as_text() != Some(expected.as_str()) {
        return Baseline::with_status(BaselineStatus::Tampered);
    }
    let mut baseline = Baseline::with_status(BaselineStatus::Loaded);
    for (key, row) in entry_map.iter() {
        let Some(seen) = record(&row) else { return Baseline::with_status(BaselineStatus::Corrupt) };
        baseline.entries.insert(key_text(&key), seen);
    }
    for (key, when) in removed_map.iter() {
        let Some(when) = when.to_surrogate_text() else { return Baseline::with_status(BaselineStatus::Corrupt) };
        baseline.removed.insert(key_text(&key), when);
    }
    baseline
}

/// Write the snapshot the next run reads. Takes the store, this run's entries, the baseline they
/// were graded against and what each folder listed whole held. Returns whether it was written and
/// how many earlier removals did not fit. A disposable host writes nothing and reports success.
pub fn save_baseline(store: &BaselineStore, entries: &[AutorunEntry], base: &Baseline, listing: &DirectoryListing) -> (bool, usize) {
    if store.ephemeral {
        return (true, 0);
    }
    let Ok(moment) = clock::now() else { return (false, 0) };
    let now = iso_text(&Now { utc_microseconds: moment.utc_microseconds, local_offset_seconds: 0 });
    let state = next_state(entries, base, listing, &now);
    let rows = state.entries.iter().map(|(key, seen)| {
        let row = Value::map(vec![
            (text("digest"), Value::text(seen.digest.clone())),
            (text("location"), text(&seen.location)),
            (text("observed"), Value::Bool(seen.observed)),
        ]);
        (Value::text(key.clone()), row)
    });
    let mapping = Value::map(rows.collect());
    let gone = Value::map(state.removed.iter().map(|(key, when)| (Value::text(key.clone()), Value::text(when.clone()))).collect());
    let Some(stamp) = self_hash(&mapping, &gone) else { return (false, state.dropped) };
    let payload = Value::map(vec![
        (text("version"), Value::Integer(VERSION)),
        (text("captured"), text(&now)),
        (text("entries"), mapping),
        (text("removed"), gone),
        (text("self_hash"), text(&stamp)),
    ]);
    let Some(written) = dumps(&payload) else { return (false, state.dropped) };
    (write_file(&store.path, written.as_bytes()), state.dropped)
}

/// Write a file in one step, owner-only, replacing a link at its name. Takes the path and the
/// bytes. Returns whether a read-back matched.
fn write_file(path: &Path, bytes: &[u8]) -> bool {
    replace(path, bytes, Mode::Set(0o600), AtALink::Replace).is_ok()
}

/// Stamp what a baseline holds: the SHA-256 of its entries and removals as sorted-key JSON. Takes
/// both. Returns the hex digest, or None for a value JSON cannot write.
pub fn self_hash(entries: &Value, removed: &Value) -> Option<String> {
    let both = Value::map(vec![(text("entries"), sorted_keys(entries)), (text("removed"), sorted_keys(removed))]);
    Some(hex(&Sha256::digest(dumps(&both)?.as_bytes())))
}

/// Read a snapshot in the version-1 format, whose rows are bare digests. Takes its entries and
/// stamp. Returns the baseline with its status.
fn restored_from_version_1(entries: &Value, stamp: &Value) -> Baseline {
    let Some(rows) = entries.as_map() else { return Baseline::with_status(BaselineStatus::Corrupt) };
    if rows.iter().any(|(_, row)| row.to_surrogate_text().is_none()) {
        return Baseline::with_status(BaselineStatus::Tampered);
    }
    let expected = dumps(&sorted_keys(entries)).map(|written| hex(&Sha256::digest(written.as_bytes())));
    if expected.is_none() || stamp.as_text() != expected.as_deref() {
        return Baseline::with_status(BaselineStatus::Tampered);
    }
    let mut baseline = Baseline::with_status(BaselineStatus::Loaded);
    for (key, row) in rows.iter() {
        let digest = row.to_surrogate_text().unwrap_or_else(|| SurrogateText::from(""));
        baseline.entries.insert(key_text(&key), Seen { digest, location: String::new(), observed: true });
    }
    baseline
}

/// Read one stored row into a record: a text digest, a known surface name, and a boolean observed
/// flag that defaults to true. Takes the row. Returns the record, or None.
fn record(row: &Value) -> Option<Seen> {
    row.as_map()?;
    let digest = row.get("digest")?.to_surrogate_text()?;
    let location = row.get("location")?.as_text()?.to_string();
    let observed = match row.get("observed") {
        None => true,
        Some(Value::Bool(flag)) => flag,
        Some(_) => return None,
    };
    is_location(&location).then_some(Seen { digest, location, observed })
}

fn text(value: &str) -> Value {
    Value::text(SurrogateText::from(value))
}

fn key_text(key: &Value) -> SurrogateText {
    key.to_surrogate_text().unwrap_or_else(|| SurrogateText::from(""))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Tell whether a value equals a whole number by Python's `==`, a bool counting 0 or 1. Takes the value and the number. Returns the answer.
fn number_equals(value: &Value, number: i64) -> bool {
    match value {
        Value::Integer(held) => *held == number,
        Value::UnboundedInteger(held) => held.to_i64() == Some(number),
        Value::Bool(flag) => i64::from(*flag) == number,
        Value::Float(held) => *held == number as f64,
        _ => false,
    }
}

/// Keep one entry per key in every mapping, the last value at the first key's place, like a Python
/// dict built from JSON. Takes the value. Returns the copy.
fn deduplicated(value: &Value) -> Value {
    match value {
        Value::Map(entries) => {
            let mut kept: Vec<(Value, Value)> = Vec::new();
            for (key, item) in entries.iter() {
                let item = deduplicated(&item);
                match kept.iter_mut().find(|(held, _)| *held == key) {
                    Some(slot) => slot.1 = item,
                    None => kept.push((key, item)),
                }
            }
            Value::map(kept)
        }
        Value::List(items) => Value::list(items.iter().map(|item| deduplicated(&item)).collect()),
        other => other.clone(),
    }
}

/// Order every mapping's keys by code point, like `json.dumps(sort_keys=True)`. Takes the
/// value. Returns the copy.
fn sorted_keys(value: &Value) -> Value {
    match value {
        Value::Map(entries) => {
            let mut sorted: Vec<(Value, Value)> = entries.iter().map(|(key, item)| (key, sorted_keys(&item))).collect();
            sorted.sort_by_cached_key(|(key, _)| key.to_surrogate_text().map(|text| text.code_points()).unwrap_or_default());
            Value::map(sorted)
        }
        Value::List(items) => Value::list(items.iter().map(|item| sorted_keys(&item)).collect()),
        other => other.clone(),
    }
}
