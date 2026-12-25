//! Keeps what saw's git hooks found for one git command, as main keeps it: the outcome of a complete
//! check of an operation, and the infected findings already shown. Keeps too that a check ran out of time.

mod operation;
mod ran_out;
mod shown;

pub use operation::{git_command, git_started, names_git, one_run_of, operation_key, seconds_now};
pub use ran_out::{ran_out_of_time_already, remember_ran_out_of_time};
pub use shown::{digest_of, findings_shown, remember_shown};

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::{Shared, Value};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::value_writing::dumps;

use crate::ledger::clean_trees::roots::{names_a_folder, same_text, written_as};
use crate::ledger::record_file::{field, read_object};
use crate::records::Records;

const SAME_CHECK_WITHIN_SECONDS: f64 = 60.0;
const MOST_REPOSITORIES_HELD: usize = 256;
const LARGEST_CHECKS_RECORD: u64 = 1024 * 1024;

/// Read the outcome a complete check of the same git operation found in a repository moments ago,
/// 0 or 1, or None when none is recorded or the record cannot be read.
pub fn outcome_already_found(records: &Records, stores: &Stores, root: &Path, operation: &str, now: f64) -> Option<u8> {
    match kept_check(records, stores, root, operation, now)? {
        Value::Integer(outcome @ (0 | 1)) => u8::try_from(outcome).ok(),
        _ => None,
    }
}

/// Read what a check of the same git operation in a repository was kept as moments ago.
fn kept_check(records: &Records, stores: &Stores, root: &Path, operation: &str, now: f64) -> Option<Value> {
    let last = entry_for(&checks_made(records, stores)?, &written_as(root)?)?;
    if !made_moments_ago(&last, operation, now, SAME_CHECK_WITHIN_SECONDS) {
        return None;
    }
    field(last.as_map()?, "outcome")
}

/// Record the outcome of a complete check of a git operation, 0 or 1, beside the newest repositories
/// with folders still there.
pub fn record_outcome(records: &Records, stores: &Stores, root: &Path, operation: &str, outcome: u8, now: f64) {
    if outcome <= 1 {
        keep_check(records, stores, root, operation, Value::Integer(i64::from(outcome)), now);
    }
}

/// Keep a repository's last check and its outcome, beside the newest repositories with folders still there.
fn keep_check(records: &Records, stores: &Stores, root: &Path, operation: &str, outcome: Value, now: f64) {
    let Some(root) = written_as(root) else { return };
    let mut held: Vec<(Value, Value)> = checks_made(records, stores)
        .map(|record| record.iter().filter(|(named, made)| made.as_map().is_some() && names_a_folder(named) && !same_text(named, &root)).collect())
        .unwrap_or_default();
    let made = vec![(text("operation"), text(operation)), (text("at"), Value::Float(now)), (text("outcome"), outcome)];
    held.push((Value::text(root), Value::map(made)));
    held.sort_by(|first, second| when(&first.1).partial_cmp(&when(&second.1)).unwrap_or(Ordering::Equal));
    let newest = held.split_off(held.len().saturating_sub(MOST_REPOSITORIES_HELD));
    if let Some(written) = dumps(&Value::map(newest)) {
        let _ = records.replace(&stores.hook_checks_made(), written.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted);
    }
}

fn checks_made(records: &Records, stores: &Stores) -> Option<Shared<(Value, Value)>> {
    let path = stores.hook_checks_made();
    if fs::metadata(&path).is_ok_and(|found| found.len() > LARGEST_CHECKS_RECORD) {
        return None;
    }
    read_object(records, &path, AtALink::FollowTrusted).ok().flatten()
}

/// Find a repository's entry in a record, the last one for a name written twice.
fn entry_for(record: &Shared<(Value, Value)>, root: &SurrogateText) -> Option<Value> {
    record.iter().filter(|(named, _)| same_text(named, root)).last().map(|(_, made)| made)
}

/// Tell whether an entry was made for this operation within some seconds of now.
fn made_moments_ago(last: &Value, operation: &str, now: f64, within: f64) -> bool {
    let Some(made) = last.as_map() else { return false };
    if field(made, "operation").as_ref().and_then(Value::as_text) != Some(operation) {
        return false;
    }
    let at = match field(made, "at") {
        Some(Value::Integer(at)) => at as f64,
        Some(Value::Float(at)) => at,
        _ => return false,
    };
    (0.0..within).contains(&(now - at))
}

fn when(made: &Value) -> f64 {
    match made.as_map().and_then(|made| field(made, "at")) {
        Some(Value::Integer(at)) => at as f64,
        Some(Value::Float(at)) => at,
        _ => 0.0,
    }
}

fn text(word: &str) -> Value {
    Value::Text(word.to_string())
}
