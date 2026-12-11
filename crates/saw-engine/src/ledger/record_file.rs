//! Reads one ledger record that holds a JSON object, and says why a record that is there could not
//! be read.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use saw_platform::records::{NotKept, RecordError, Records};
use saw_platform::sandbox::write::AtALink;
use saw_utils::data_value::{Shared, Value};
use saw_utils::json::reading::loads_nested_at_most;
use saw_utils::read_error::ReadErrorKind;

/// The most arrays and objects a ledger record holds inside each other. saw writes four.
pub const MAX_RECORD_NESTING: usize = 100;

/// A record read, and why it was read as empty when it was there but could not be read.
#[derive(Debug)]
#[must_use = "a problem reading the record must be reported before the record is saved over"]
pub struct Loaded<R> {
    pub record: R,
    pub problem: Option<LoadProblem>,
}

/// Why a record that was there was read as empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadProblem {
    NotKept(NotKept),
    Unreadable(UnreadableRecord),
}

/// What made a record unreadable.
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

/// Read a record that holds a JSON object. Takes the records, its path and what to do at a link at
/// its name: refuse it, or read through it. Returns the object's entries, none for a record not there,
/// or why a record that is there could not be read.
pub fn read_object(records: &Records, path: &Path, at_a_link: AtALink) -> Result<Option<Shared<(Value, Value)>>, LoadProblem> {
    let unreadable = |reason| Err(LoadProblem::Unreadable(reason));
    if matches!(at_a_link, AtALink::Refuse) && fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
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

/// Find an entry of a record by its name. Takes the entries and the name. Returns its value, the
/// last one for a name written twice, as `json.loads` keeps it.
pub fn field(entries: &Shared<(Value, Value)>, name: &str) -> Option<Value> {
    entries.iter().find(|(key, _)| key.as_text() == Some(name)).map(|(_, value)| value)
}
