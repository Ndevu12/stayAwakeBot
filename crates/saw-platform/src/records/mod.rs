//! The folder saw keeps its records in, under the operator's cache folder, and every read and write
//! of a record: none while that folder, or the folder the record itself lies in, is inside a git
//! repository.

mod access;
mod kept;

use std::fmt;
use std::io;

use crate::programs::git::Notice;
use crate::sandbox::write::WriteError;

pub use kept::Records;

/// What saw says, once per run, while it keeps no records.
pub const NOT_KEPT: &str = "Every check starts over because XDG_CACHE_HOME lies inside a git repository. \
                            Set XDG_CACHE_HOME to a folder outside every git repository.";

/// A record read or written while saw's record folder, or the record's own folder, lies inside a
/// git repository or git gave no answer about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotKept {
    /// What saw says about git when git gave no answer, none when it answered.
    pub git_notice: Option<Notice>,
}

impl NotKept {
    /// Return what saw says while it keeps no records.
    pub fn says(&self) -> &'static str {
        NOT_KEPT
    }
}

impl fmt::Display for NotKept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(NOT_KEPT)
    }
}

impl std::error::Error for NotKept {}

/// Why a record was not read, or a folder for records not made.
#[derive(Debug)]
pub enum RecordError {
    /// saw keeps no records there.
    NotKept(NotKept),
    /// The record could not be read as text.
    Read(io::Error),
    /// The folder could not be made.
    Write(WriteError),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::NotKept(not_kept) => write!(f, "{not_kept}"),
            RecordError::Read(error) => write!(f, "{error}"),
            RecordError::Write(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RecordError {}
