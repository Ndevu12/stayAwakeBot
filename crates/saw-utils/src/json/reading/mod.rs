//! Reads JSON exactly as main's `json.loads` reads it, from text or from bytes: the same values of
//! the same types, the same documents refused, and the same error text. The error text is the one
//! Python 3.13 and later write.

use std::fmt;

use crate::data_value::Value;
use crate::read_error::ReadErrorKind;

mod encoding;
mod numbers;
mod parser;
mod strings;

/// The deepest nesting read: above the deepest main reads when called at the top level.
pub const MAX_NESTING: usize = 200_000;

/// Why a JSON document could not be read, with the text of the exception main raises for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    exception: ReadErrorKind,
    text: String,
}

impl JsonError {
    /// Return the exception main raises. Returns it.
    pub fn exception(&self) -> ReadErrorKind {
        self.exception
    }

    /// Build an error. Takes the exception and its text. Returns the error.
    fn raised(exception: ReadErrorKind, text: String) -> JsonError {
        JsonError { exception, text }
    }

    /// Build a JSONDecodeError, naming its place as Python does. Takes the message, the document's
    /// code points and the position. Returns the error.
    fn decode(message: &str, points: &[u32], position: usize) -> JsonError {
        let before = &points[..position.min(points.len())];
        let line = before.iter().filter(|point| **point == 0x0a).count() + 1;
        let column = before.iter().rposition(|point| *point == 0x0a).map_or(position + 1, |newline| position - newline);
        let text = format!("{message}: line {line} column {column} (char {position})");
        JsonError::raised(ReadErrorKind::JSONDecodeError, text)
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl std::error::Error for JsonError {}

/// Read a JSON document from text as `json.loads` reads a str. Takes the text. Returns the value,
/// or the error main raises.
pub fn loads(text: &str) -> Result<Value, JsonError> {
    loads_nested_at_most(text, MAX_NESTING)
}

/// Read a JSON document from text as `loads` reads it, refusing it with main's `RecursionError` past
/// a nesting of the caller's choosing. Takes the text and the most arrays and objects one may hold
/// inside each other. Returns the value, or the error.
pub fn loads_nested_at_most(text: &str, max_nesting: usize) -> Result<Value, JsonError> {
    document_nested_at_most(text, max_nesting.min(MAX_NESTING))
}

/// Read a JSON document from text as `loads` reads it, however deeply its arrays and objects nest.
pub fn loads_at_any_depth(text: &str) -> Result<Value, JsonError> {
    document_nested_at_most(text, usize::MAX)
}

fn document_nested_at_most(text: &str, max_nesting: usize) -> Result<Value, JsonError> {
    let points: Vec<u32> = text.chars().map(u32::from).collect();
    if points.first() == Some(&0xfeff) {
        return Err(JsonError::decode("Unexpected UTF-8 BOM (decode using utf-8-sig)", &points, 0));
    }
    parser::document(&points, max_nesting)
}

/// Read a JSON document from bytes as `json.loads` reads bytes, its encoding told from its first
/// bytes. Takes the bytes. Returns the value, or the error main raises.
pub fn loads_bytes(bytes: &[u8]) -> Result<Value, JsonError> {
    bytes_nested_at_most(bytes, MAX_NESTING)
}

/// Read a JSON document from bytes as `loads_bytes` reads it, however deeply its arrays and objects nest.
pub fn loads_bytes_at_any_depth(bytes: &[u8]) -> Result<Value, JsonError> {
    bytes_nested_at_most(bytes, usize::MAX)
}

fn bytes_nested_at_most(bytes: &[u8], max_nesting: usize) -> Result<Value, JsonError> {
    let points = encoding::decoded(bytes).map_err(|text| JsonError::raised(ReadErrorKind::UnicodeDecodeError, text))?;
    parser::document(&points, max_nesting)
}
