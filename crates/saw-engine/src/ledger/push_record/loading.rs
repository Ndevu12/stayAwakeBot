//! Reads a push record as main reads it, keeping only entries of the shapes it writes, and says why a
//! record that is there could not be read.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::records::{NotKept, RecordError, Records};
use saw_utils::data_value::{Shared, Value};
use saw_utils::json::reading::loads_nested_at_most;
use saw_utils::read_error::ReadErrorKind;

use super::PushRecord;
use crate::policy::PolicyFingerprint;

/// The most arrays and objects a push record holds inside each other. saw writes four.
pub const MAX_RECORD_NESTING: usize = 100;

/// A record read, and why it was read as empty when it was there but could not be read.
#[derive(Debug)]
#[must_use = "a problem reading the record must be reported before the record is saved over"]
pub struct Loaded {
    pub record: PushRecord,
    pub problem: Option<LoadProblem>,
}

/// Why a record that was there was read as empty. The versions an earlier push left to read are
/// lost with it: the caller says that part of the check of an earlier push could not be kept and
/// names `saw scan --history`, before a save writes a fresh record over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadProblem {
    NotKept(NotKept),
    Unreadable(UnreadableRecord),
}

/// What made a push record unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableRecord {
    /// Reading it failed, other than by its absence.
    ReadFailed(ErrorKind),
    /// A link stands at its name.
    Link,
    /// It is not UTF-8 text.
    NotText,
    /// It is not JSON.
    NotJson,
    /// It holds arrays and objects nested past `MAX_RECORD_NESTING`.
    TooDeep,
    /// It is JSON, but not an object.
    NotAnObject,
}

impl PushRecord {
    /// Read a repository's record under a policy. Takes the records, the record's path
    /// (`Stores::push_record`) and the policy, none when it has no name. Returns the record, with
    /// verified versions from another policy dropped and what was still to read kept, empty for a
    /// record not there, and empty with the problem for a record that could not be read.
    pub fn load(records: &Records, path: PathBuf, policy: Option<&PolicyFingerprint>) -> Loaded {
        let mut record = PushRecord::new(path, policy);
        let problem = match body(records, &record.path) {
            Ok(Some(body)) => {
                record.take(&body);
                None
            }
            Ok(None) => None,
            Err(problem) => Some(problem),
        };
        Loaded { record, problem }
    }

    fn take(&mut self, body: &Shared<(Value, Value)>) {
        let same_policy = match (&self.policy, field(body, "policy")) {
            (Some(policy), Some(Value::Text(written))) => written == policy.as_text(),
            _ => false,
        };
        if let (true, Some(Value::List(verified))) = (same_policy, field(body, "verified")) {
            self.verified = verified.iter().filter_map(|key| key.to_surrogate_text()).collect();
        }
        if let Some(Value::List(unlisted)) = field(body, "unlisted") {
            self.unlisted = unlisted.iter().filter(is_unlisted_commit).collect();
        }
        if let Some(Value::List(pending)) = field(body, "pending") {
            self.pending = pending.iter().filter(is_pending_version).collect();
        }
    }
}

fn body(records: &Records, path: &Path) -> Result<Option<Shared<(Value, Value)>>, LoadProblem> {
    let unreadable = |reason| Err(LoadProblem::Unreadable(reason));
    if fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
        return unreadable(UnreadableRecord::Link);
    }
    let text = match records.read_text(path) {
        Ok(text) => text,
        Err(RecordError::NotKept(not_kept)) => return Err(LoadProblem::NotKept(not_kept)),
        Err(RecordError::Read(error)) => match error.kind() {
            ErrorKind::NotFound => return Ok(None),
            ErrorKind::InvalidData => return unreadable(UnreadableRecord::NotText),
            kind => return unreadable(UnreadableRecord::ReadFailed(kind)),
        },
        Err(RecordError::Write(_)) => return unreadable(UnreadableRecord::ReadFailed(ErrorKind::Other)),
    };
    match loads_nested_at_most(&text, MAX_RECORD_NESTING) {
        Ok(Value::Map(body)) => Ok(Some(body)),
        Ok(_) => unreadable(UnreadableRecord::NotAnObject),
        Err(error) if error.exception() == ReadErrorKind::RecursionError => unreadable(UnreadableRecord::TooDeep),
        Err(_) => unreadable(UnreadableRecord::NotJson),
    }
}

fn field(entries: &Shared<(Value, Value)>, name: &str) -> Option<Value> {
    entries.iter().find(|(key, _)| key.as_text() == Some(name)).map(|(_, value)| value)
}

fn is_text(value: Option<Value>) -> bool {
    matches!(value, Some(Value::Text(_) | Value::TextWithSurrogates(_)))
}

fn is_unlisted_commit(entry: &Value) -> bool {
    let Value::Map(entry) = entry else { return false };
    let parents_are_text = match field(entry, "parents") {
        Some(Value::List(parents)) => parents.iter().all(|parent| is_text(Some(parent))),
        _ => false,
    };
    is_text(field(entry, "commit")) && is_text(field(entry, "role")) && parents_are_text
}

fn is_pending_version(entry: &Value) -> bool {
    let Value::Map(entry) = entry else { return false };
    ["path", "oid", "commit"].iter().all(|name| is_text(field(entry, name)))
}
