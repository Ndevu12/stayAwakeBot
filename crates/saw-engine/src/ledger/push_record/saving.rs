//! Writes a push record as main writes it.

use std::fmt;

use saw_platform::records::{NotKept, RecordError, Records};
use saw_platform::sandbox::write::{AtALink, Mode, WriteError};
use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;

use super::{PushRecord, by_code_point};

/// Why a push record was not written.
#[derive(Debug)]
pub enum SaveError {
    /// saw keeps no records where the record lies.
    NotKept(NotKept),
    /// An entry holds a value JSON cannot hold, in the list `which` names: `pending` or `unlisted`.
    NotJson { which: &'static str },
    /// Writing it, or reading it back unchanged, failed.
    NotWritten(WriteError),
}

impl fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SaveError::NotKept(not_kept) => not_kept.fmt(formatter),
            SaveError::NotJson { which } => write!(
                formatter,
                "saw: the push record was not written: an entry in its {which} list cannot be written as JSON \u{2014} this is a defect in saw; please report it"
            ),
            SaveError::NotWritten(error) => write!(formatter, "saw: the push record was not written: {error}"),
        }
    }
}

impl std::error::Error for SaveError {}

impl PushRecord {
    /// Return the text `save` writes: the policy, the verified versions in order, the versions
    /// still to read and the unlisted commits, as `json.dumps` writes them. Returns it, or None
    /// when an entry holds a value JSON cannot hold.
    pub fn written_form(&self) -> Option<String> {
        let mut verified: Vec<&_> = self.verified.iter().collect();
        verified.sort_by(|first, second| by_code_point(first, second));
        let policy = self.policy.as_ref().map_or(Value::Null, |policy| Value::Text(policy.as_text().to_string()));
        let body = Value::map(vec![
            (named("policy"), policy),
            (named("verified"), Value::list(verified.into_iter().map(|key| Value::text(key.clone())).collect())),
            (named("pending"), Value::list(self.pending.clone())),
            (named("unlisted"), Value::list(self.unlisted.clone())),
        ]);
        dumps(&body)
    }

    /// Write the record in one step, refusing a link at its name. Takes the records. Returns nothing
    /// once it is written and read back unchanged, or why it was not: `NotKept` while saw keeps no
    /// records where it lies, `NotJson` naming the list holding an entry JSON cannot hold, else
    /// `NotWritten`.
    pub fn save(&self, records: &Records) -> Result<(), SaveError> {
        let text = self.written_form().ok_or_else(|| SaveError::NotJson { which: self.list_json_cannot_hold() })?;
        match records.replace(&self.path, text.as_bytes(), Mode::Set(0o600), AtALink::Refuse) {
            Ok(()) => Ok(()),
            Err(RecordError::NotKept(not_kept)) => Err(SaveError::NotKept(not_kept)),
            Err(RecordError::Write(error)) => Err(SaveError::NotWritten(error)),
            Err(RecordError::Read(error)) => Err(SaveError::NotWritten(WriteError::Io(error))),
        }
    }

    fn list_json_cannot_hold(&self) -> &'static str {
        if dumps(&Value::list(self.pending.clone())).is_none() { "pending" } else { "unlisted" }
    }
}

fn named(name: &str) -> Value {
    Value::Text(name.to_string())
}
