//! Writes and trims a value read from a workflow as Python's `str`, `strip` and `lower` do.

use saw_utils::characters::{is_space, lowercase_text};
use saw_utils::data_value::Value;

/// Write a value as Python's `str` writes it, with blanks trimmed. Takes the value. Returns the text.
pub fn stripped_text(value: &Value) -> String {
    value.display_text().trim_matches(is_space).to_string()
}

/// Write a value as Python's `str(value).strip().lower()` does. Takes the value. Returns the text.
pub fn folded_text(value: &Value) -> String {
    lowercase_text(&stripped_text(value))
}

/// Tell whether a value is a Python `str`. Takes the value. Returns the answer.
pub fn is_text(value: &Value) -> bool {
    matches!(value, Value::Text(_) | Value::TextWithSurrogates(_))
}
