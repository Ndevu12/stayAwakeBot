//! Reads TOML as Python 3.14's `tomllib.loads` reads it: the same documents accepted, the same
//! refused, and the same values, a local time included.

mod flags;
mod reader;
mod scalars;
mod statements;
mod strings;
mod tables;
mod values;

use std::fmt;

use crate::data_value::Value;
use crate::read_error::ReadErrorKind;

/// The most parts a dotted key may have, Python's default recursion limit.
pub const MAX_KEY_PARTS: usize = 1000;

/// The deepest stack of tomllib's Python functions a read may reach, its `loads` counted as one:
/// main's `saw scan` calls `loads` 18 frames deep, under Python's recursion limit of 1000.
pub const MAX_FRAMES: usize = 983;

/// Why a TOML text was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlError {
    /// The text is not TOML: `tomllib.TOMLDecodeError`, a `ValueError`, with its message.
    Decode(String),
    /// tomllib raised another Python exception, with its text.
    Raised { exception: ReadErrorKind, text: String },
}

impl TomlError {
    /// Tell whether Python reports the error as a `ValueError`, as `TOMLDecodeError` is one.
    /// Returns the answer.
    pub fn is_value_error(&self) -> bool {
        matches!(self, TomlError::Decode(_) | TomlError::Raised { exception: ReadErrorKind::ValueError, .. })
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TomlError::Decode(message) | TomlError::Raised { text: message, .. } => formatter.write_str(message),
        }
    }
}

impl std::error::Error for TomlError {}

/// Read a TOML document. Takes its text. Returns its top table as a mapping, or why tomllib
/// refuses it.
pub fn loads(text: &str) -> Result<Value, TomlError> {
    let source = text.replace("\r\n", "\n");
    reader::Reader::new(&source).document()
}
