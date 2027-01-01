//! The record of what this machine has seen running, kept between runs: each code fingerprint, when
//! it was first and last seen, how often, whether saw identified it, and whether it was ended.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::{read_regular, Follow};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::{dumps, dumps_with_sorted_keys};
use saw_utils::numbers::{int_from_text, UnboundedInt};
use sha2::{Digest, Sha256};

use super::live_code::{fingerprint, LiveCode};
use saw_utils::encodings::hex::lower_hex;

/// The most entries of each kind, identified and not, the record keeps.
const MOST_ENTRIES: usize = 512;
const MOST_BYTES: u64 = 4 << 20;
const MOST_TIME_LETTERS: usize = 64;

/// How far the record as read can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordState {
    Absent,
    Loaded,
    Corrupt,
    Edited,
}

/// What the record holds about one code fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub first: SurrogateText,
    pub last: SurrogateText,
    pub times: UnboundedInt,
    pub identified: bool,
    pub ended: UnboundedInt,
    pub last_ended: SurrogateText,
}

/// The record as read, in the order it holds its entries, and how far it can be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRunning {
    pub entries: Vec<(SurrogateText, Sighting)>,
    pub state: RecordState,
    pub last_pass: SurrogateText,
}

/// One sighting this run makes: the code a process holds, why it is live code, and whether saw
/// identified it.
pub struct SeenNow<'a> {
    pub code: &'a str,
    pub reason: &'a str,
    pub confirmed: bool,
}

impl<'a> From<&'a LiveCode> for SeenNow<'a> {
    fn from(live: &'a LiveCode) -> SeenNow<'a> {
        SeenNow { code: &live.code, reason: &live.reason, confirmed: live.confirmed }
    }
}

/// Find where the record is kept.
pub fn seen_running_path(env: &Environment) -> PathBuf {
    Stores::new(env).live_code()
}

impl SeenRunning {
    /// A record in the given state holding nothing.
    pub fn empty(state: RecordState) -> SeenRunning {
        SeenRunning { entries: Vec::new(), state, last_pass: SurrogateText::from("") }
    }

    /// Tell whether this run may say anything about what came before.
    pub fn trusted(&self) -> bool {
        self.state == RecordState::Loaded
    }

    fn sighting(&self, key: &SurrogateText) -> Option<&Sighting> {
        self.entries.iter().find(|(held, _)| held == key).map(|(_, sighting)| sighting)
    }

    /// Tell whether code seen now had gone and is running again: the trusted record saw it ended at
    /// its last sighting, or missing from the last pass.
    pub fn came_back(&self, key: &str) -> bool {
        let Some(seen) = self.sighting(&SurrogateText::from(key)).filter(|_| self.trusted()) else { return false };
        if seen.last.code_points().is_empty() {
            return false;
        }
        let ended_then = seen.last_ended == seen.last;
        let missing_since = !self.last_pass.code_points().is_empty() && seen.last != self.last_pass;
        ended_then || missing_since
    }
}

/// Read the record. Every failure to read it is a state of the record.
pub fn load(path: &Path) -> SeenRunning {
    if std::fs::symlink_metadata(path).is_err() {
        return SeenRunning::empty(RecordState::Absent);
    }
    let Ok(raw) = read_regular(path, MOST_BYTES, Follow::Links, None) else { return SeenRunning::empty(RecordState::Corrupt) };
    parsed(&String::from_utf8_lossy(&raw)).unwrap_or_else(|| SeenRunning::empty(RecordState::Corrupt))
}

/// Turn the record's text into a record, none where main's reading raises.
fn parsed(text: &str) -> Option<SeenRunning> {
    let data = loads(text).ok()?;
    let Some(held) = data.as_map().and(data.get("entries")) else { return Some(SeenRunning::empty(RecordState::Corrupt)) };
    let Some(rows) = held.as_map() else { return Some(SeenRunning::empty(RecordState::Corrupt)) };
    let current = is_two(data.get("version"));
    let mut entries: Vec<(SurrogateText, Sighting)> = Vec::new();
    for (key, row) in rows.iter() {
        if row.as_map().is_none() {
            return Some(SeenRunning::empty(RecordState::Corrupt));
        }
        let last = time_text(row.get("last"));
        let ended = whole_count(row.get("ended"))?;
        let last_ended = if current {
            time_text(row.get("last_ended"))
        } else if ended == UnboundedInt::from_i64(0) {
            SurrogateText::from("")
        } else {
            last.clone()
        };
        let sighting = Sighting {
            first: time_text(row.get("first")),
            last,
            times: whole_count(row.get("times"))?,
            identified: row.get("identified").is_some_and(|value| value.is_truthy()),
            ended,
            last_ended,
        };
        entries.push((str_of(&key), sighting));
    }
    let last_pass = if current { time_text(data.get("last_pass")) } else { SurrogateText::from("") };
    let hashed = self_hash(held, current.then_some(&last_pass))?;
    let state = if data.get("self_hash").and_then(|value| value.as_text().map(str::to_string)) == Some(hashed) { RecordState::Loaded } else { RecordState::Edited };
    Some(SeenRunning { entries, state, last_pass })
}

/// Tell whether a value equals 2, a whole float included.
fn is_two(value: Option<Value>) -> bool {
    match value {
        Some(Value::Integer(number)) => number == 2,
        Some(Value::Float(number)) => number == 2.0,
        _ => false,
    }
}

/// Read a value as `int(value or 0)` reads it, none where that raises.
fn whole_count(value: Option<Value>) -> Option<UnboundedInt> {
    let value = value.filter(Value::is_truthy).unwrap_or(Value::Integer(0));
    match value {
        Value::Bool(on) => Some(UnboundedInt::from_i64(i64::from(on))),
        Value::Integer(number) => Some(UnboundedInt::from_i64(number)),
        Value::UnboundedInteger(number) => Some((*number).clone()),
        Value::Float(number) if number.is_finite() => UnboundedInt::from_whole_float(number.trunc()),
        Value::Text(text) => int_from_text(&text, 10).ok(),
        _ => None,
    }
}

/// Write a value as text cut to the record's longest time, lone surrogates kept.
fn time_text(value: Option<Value>) -> SurrogateText {
    let whole = value.map_or_else(|| SurrogateText::from(""), |value| str_of(&value));
    SurrogateText::from_code_points(whole.code_points().into_iter().take(MOST_TIME_LETTERS).collect())
}

/// Write a value as `str(value)` writes it, lone surrogates kept.
fn str_of(value: &Value) -> SurrogateText {
    value.to_surrogate_text().unwrap_or_else(|| SurrogateText::from(value.display_text().as_str()))
}

/// Hash what the record holds: its rows, and from version 2 its last pass. None for rows that cannot
/// be written.
fn self_hash(rows: Value, last_pass: Option<&SurrogateText>) -> Option<String> {
    let held = match last_pass {
        None => rows,
        Some(last_pass) => Value::map(vec![(Value::plain_text("entries"), rows), (Value::plain_text("last_pass"), Value::text(last_pass.clone()))]),
    };
    let written = dumps_with_sorted_keys(&held)?;
    Some(lower_hex(&Sha256::digest(written.as_bytes())))
}

/// Fold this run's sightings and the fingerprints it ended into the record read at its start,
/// keeping the newest entries of each kind, identified and not.
pub fn record(before: &SeenRunning, seen: &[SeenNow<'_>], ended_keys: &[String], stamp: &str) -> SeenRunning {
    let stamp = SurrogateText::from(stamp);
    let mut entries: Vec<(SurrogateText, Sighting)> =
        if matches!(before.state, RecordState::Loaded | RecordState::Edited) { before.entries.clone() } else { Vec::new() };
    let mut position: HashMap<SurrogateText, usize> = entries.iter().enumerate().map(|(index, (key, _))| (key.clone(), index)).collect();
    let one = UnboundedInt::from_i64(1);
    for item in seen {
        let short = fingerprint(item.code);
        let key = if short.is_empty() { format!("noncode:{}", item.reason) } else { short };
        let ended_now = ended_keys.contains(&key);
        let key = SurrogateText::from(key.as_str());
        let prior = position.get(&key).map(|index| entries[*index].1.clone());
        let prior = prior.unwrap_or_else(|| Sighting {
            first: stamp.clone(),
            last: SurrogateText::from(""),
            times: UnboundedInt::from_i64(0),
            identified: false,
            ended: UnboundedInt::from_i64(0),
            last_ended: SurrogateText::from(""),
        });
        let sighting = Sighting {
            first: if prior.first.code_points().is_empty() { stamp.clone() } else { prior.first },
            last: stamp.clone(),
            times: prior.times.plus(&one),
            identified: prior.identified || item.confirmed,
            ended: if ended_now { prior.ended.plus(&one) } else { prior.ended },
            last_ended: if ended_now { stamp.clone() } else { prior.last_ended },
        };
        match position.get(&key) {
            Some(index) => entries[*index].1 = sighting,
            None => {
                position.insert(key.clone(), entries.len());
                entries.push((key, sighting));
            }
        }
    }
    let (identified, others): (Vec<_>, Vec<_>) = entries.into_iter().partition(|(_, sighting)| sighting.identified);
    let mut kept = newest(others);
    kept.extend(newest(identified));
    SeenRunning { entries: kept, state: RecordState::Loaded, last_pass: stamp }
}

/// Keep the most recently seen entries, newest first once there are more than the record keeps.
fn newest(mut entries: Vec<(SurrogateText, Sighting)>) -> Vec<(SurrogateText, Sighting)> {
    if entries.len() <= MOST_ENTRIES {
        return entries;
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.1.last.code_points()));
    entries.truncate(MOST_ENTRIES);
    entries
}

/// Write the record in one step, telling whether it was written.
pub fn save(record: &SeenRunning, path: &Path) -> bool {
    let rows = Value::map(
        record
            .entries
            .iter()
            .map(|(key, seen)| {
                let row = Value::map(vec![
                    (Value::plain_text("first"), Value::text(seen.first.clone())),
                    (Value::plain_text("last"), Value::text(seen.last.clone())),
                    (Value::plain_text("times"), Value::integer(seen.times.clone())),
                    (Value::plain_text("identified"), Value::Bool(seen.identified)),
                    (Value::plain_text("ended"), Value::integer(seen.ended.clone())),
                    (Value::plain_text("last_ended"), Value::text(seen.last_ended.clone())),
                ]);
                (Value::text(key.clone()), row)
            })
            .collect(),
    );
    let Some(hashed) = self_hash(rows.clone(), Some(&record.last_pass)) else { return false };
    let payload = Value::map(vec![
        (Value::plain_text("version"), Value::Integer(2)),
        (Value::plain_text("entries"), rows),
        (Value::plain_text("last_pass"), Value::text(record.last_pass.clone())),
        (Value::plain_text("self_hash"), Value::Text(hashed)),
    ]);
    let Some(written) = dumps(&payload) else { return false };
    write::replace(path, written.as_bytes(), Mode::Set(0o600), AtALink::Refuse).is_ok()
}
