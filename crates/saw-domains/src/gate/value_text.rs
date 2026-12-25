//! Writes a value read from a workflow as text, trimmed and folded to lower case for comparison.

use saw_utils::characters::{is_space, lowercase_text};
use saw_utils::data_value::Value;

/// Write a value as text with the blanks around it trimmed.
pub fn stripped_text(value: &Value) -> String {
    value.display_text().trim_matches(is_space).to_string()
}

/// Write a value as trimmed, lower-case text.
pub fn folded_text(value: &Value) -> String {
    lowercase_text(&stripped_text(value))
}

/// Tell whether a value is text.
pub fn is_text(value: &Value) -> bool {
    matches!(value, Value::Text(_) | Value::TextWithSurrogates(_))
}
