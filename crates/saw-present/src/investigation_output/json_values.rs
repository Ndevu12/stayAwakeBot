//! Builds the JSON values the indicator and timeline documents are written from.

use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};

/// Give a JSON object with its keys in the order given.
pub fn object(fields: Vec<(&str, Value)>) -> Value {
    Value::map(fields.into_iter().map(|(key, item)| (Value::plain_text(key), item)).collect())
}

/// Give a text value.
pub fn text(content: &str) -> Value {
    Value::plain_text(content)
}

/// Give a list of text values.
pub fn texts<S: AsRef<str>>(items: &[S]) -> Value {
    Value::list(items.iter().map(|item| Value::plain_text(item.as_ref())).collect())
}

/// Give a text value, or null when there is none.
pub fn text_or_null(content: Option<&str>) -> Value {
    content.map_or(Value::Null, Value::plain_text)
}

/// Write a value as indented JSON with a last line end.
pub fn indented(document: &Value) -> Result<String, String> {
    Ok(to_string(document, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}

/// Write a value as JSON on one line, with no line end.
pub fn one_line(document: &Value) -> Result<String, String> {
    to_string(document, Style::LINE).map_err(|error| error.to_string())
}
