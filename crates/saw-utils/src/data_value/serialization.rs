//! Writes a value as main's `json.dumps(default=str)` writes it, mappings in the order they were
//! written. An integer past the range of i128 is written in a JSON string of its digits, where main
//! writes the number itself.

use serde::ser::{Serialize, SerializeSeq, Serializer};

use super::Value;
use crate::encodings::surrogate_text::SurrogateText;

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(value) => serializer.serialize_bool(*value),
            Value::Integer(value) => serializer.serialize_i64(*value),
            Value::UnboundedInteger(value) => match value.decimal_text().parse::<i128>() {
                Ok(fits) => serializer.serialize_i128(fits),
                Err(_) => serializer.serialize_str(&value.decimal_text()),
            },
            Value::Float(value) => serializer.serialize_f64(*value),
            Value::Text(text) => serializer.serialize_str(text),
            Value::TextWithSurrogates(points) => SurrogateText::CodePoints(points.to_vec()).serialize(serializer),
            Value::List(items) => serializer.collect_seq(items.iter()),
            Value::Pair(pair) => {
                let mut sequence = serializer.serialize_seq(Some(2))?;
                sequence.serialize_element(&pair.0)?;
                sequence.serialize_element(&pair.1)?;
                sequence.end()
            }
            Value::Map(entries) => serializer.collect_map(entries.iter().map(|(key, value)| (key_text(&key), value))),
            other => serializer.serialize_str(&other.display_text()),
        }
    }
}

/// Write a mapping key as Python's JSON writer writes one. Takes the key. Returns the text.
fn key_text(key: &Value) -> String {
    match key {
        Value::Bool(true) => "true".to_string(),
        Value::Bool(false) => "false".to_string(),
        Value::Null => "null".to_string(),
        other => other.display_text(),
    }
}
