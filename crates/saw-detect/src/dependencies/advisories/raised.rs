//! The exceptions main raises while it reads the advisory database, each of which stops the scan.

use std::fmt;
use std::io;

use saw_utils::data_value::Value;
use saw_utils::json::reading::JsonError;

/// An exception main raises, named by its type, with its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised {
    pub exception: String,
    pub text: String,
}

impl Raised {
    /// Build an exception. Takes its type's name and its text. Returns it.
    pub fn new(exception: &str, text: impl Into<String>) -> Raised {
        Raised { exception: exception.to_string(), text: text.into() }
    }

    /// Build the TypeError of iterating a value that cannot be iterated. Takes the value. Returns it.
    pub(crate) fn not_iterable(value: &Value) -> Raised {
        Raised::new("TypeError", format!("'{}' object is not iterable", type_name(value)))
    }

    /// Build the TypeError of holding a list or a mapping in a set. Takes the value. Returns it.
    pub(crate) fn unhashable(value: &Value) -> Raised {
        let name = type_name(value);
        Raised::new("TypeError", format!("cannot use '{name}' as a set element (unhashable type: '{name}')"))
    }

    /// Build the ValueError of unpacking a sequence into a number of names. Takes the length of the
    /// sequence and the number of names. Returns it.
    pub(crate) fn unpacking(count: usize, expected: usize) -> Raised {
        let shortage = if count < expected { "not enough" } else { "too many" };
        Raised::new("ValueError", format!("{shortage} values to unpack (expected {expected}, got {count})"))
    }

    /// Build the AttributeError of calling `get` on a value that is not a mapping. Takes the value.
    /// Returns it.
    pub(crate) fn no_get(value: &Value) -> Raised {
        Raised::new("AttributeError", format!("'{}' object has no attribute 'get'", type_name(value)))
    }

    /// Build the exception a JSON reader raised. Takes the reader's error. Returns it.
    pub(crate) fn from_json(error: &JsonError) -> Raised {
        Raised::new(&format!("{:?}", error.exception()), error.to_string())
    }

    /// Build the OSError of a read that failed after its file opened. Takes the error. Returns it.
    pub(crate) fn from_io(error: &io::Error) -> Raised {
        let shown = error.to_string();
        match error.raw_os_error() {
            Some(code) => {
                let described = shown.strip_suffix(&format!(" (os error {code})")).unwrap_or(&shown);
                Raised::new("OSError", format!("[Errno {code}] {described}"))
            }
            None => Raised::new("OSError", shown),
        }
    }
}

impl fmt::Display for Raised {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.exception, self.text)
    }
}

impl std::error::Error for Raised {}

/// Name a JSON value's Python type. Takes the value. Returns the name.
pub fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Integer(_) | Value::UnboundedInteger(_) => "int",
        Value::Float(_) => "float",
        Value::Text(_) | Value::TextWithSurrogates(_) => "str",
        Value::List(_) => "list",
        Value::Map(_) => "dict",
        Value::Bytes(_) => "bytes",
        Value::Date(_) => "date",
        Value::DateTime(_) => "datetime",
        Value::Time(_) => "time",
        Value::Set(_) => "set",
        Value::Pair(_) => "tuple",
        Value::Uid(_) => "UID",
    }
}
