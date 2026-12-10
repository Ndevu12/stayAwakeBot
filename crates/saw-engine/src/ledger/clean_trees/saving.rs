//! Writes a record of trees checked clean as main writes it.

use std::fmt;

use saw_platform::records::{NotKept, RecordError, Records};
use saw_platform::sandbox::write::{AtALink, Mode, WriteError};
use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;

use super::{CleanTrees, TreesRecord};

/// Why a record of trees was not written.
#[derive(Debug)]
pub enum SaveError {
    /// saw keeps no records where the record lies.
    NotKept(NotKept),
    /// An entry holds a value JSON cannot hold.
    NotJson,
    /// Writing it, or reading it back unchanged, failed.
    NotWritten(WriteError),
}

impl fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SaveError::NotKept(not_kept) => not_kept.fmt(formatter),
            SaveError::NotJson => write!(
                formatter,
                "saw: the record of trees checked clean was not written: an entry cannot be written as JSON \u{2014} this is a defect in saw; please report it"
            ),
            SaveError::NotWritten(error) => write!(formatter, "saw: the record of trees checked clean was not written: {error}"),
        }
    }
}

impl std::error::Error for SaveError {}

impl CleanTrees {
    /// Return the text `save` writes: each repository and what is held for it, in the order they
    /// were added, as `json.dumps` writes them. Returns it, or None when an entry holds a value JSON
    /// cannot hold.
    pub fn written_form(&self) -> Option<String> {
        dumps(&Value::map(self.entries.clone()))
    }

    /// Write the record in one step: the scan cache with a plain write through a trusted link, the
    /// settings scans readable by the user alone with a link at its name refused. Takes the records. Returns nothing once it is written and read back unchanged, or why
    /// it was not.
    pub(super) fn save(&self, records: &Records) -> Result<(), SaveError> {
        let text = self.written_form().ok_or(SaveError::NotJson)?;
        let (mode, at_a_link) = match self.which {
            TreesRecord::ScanCache => (Mode::AsAPlainWrite, AtALink::FollowTrusted),
            TreesRecord::SettingsScans => (Mode::Set(0o600), AtALink::Refuse),
        };
        match records.replace(&self.path, text.as_bytes(), mode, at_a_link) {
            Ok(()) => Ok(()),
            Err(RecordError::NotKept(not_kept)) => Err(SaveError::NotKept(not_kept)),
            Err(RecordError::Write(error)) => Err(SaveError::NotWritten(error)),
            Err(RecordError::Read(error)) => Err(SaveError::NotWritten(WriteError::Io(error))),
        }
    }
}
