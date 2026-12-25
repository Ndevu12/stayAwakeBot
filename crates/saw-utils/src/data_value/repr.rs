//! Writes a value as Python's `str` and `repr` write it.

use super::shared::write_once;
use super::{Shared, Value};
use crate::encodings::surrogate_text::replacing_surrogates;
use crate::text_forms::{float_text, quoted_bytes, quoted_code_points, quoted_text};

impl Value {
    /// Write a value as Python's `str` writes it. Returns the text.
    pub fn display_text(&self) -> String {
        match self {
            Value::Text(text) => text.clone(),
            Value::TextWithSurrogates(points) => replacing_surrogates(points),
            Value::Date(date) => date.display_text(),
            Value::DateTime(moment) => moment.display_text(),
            Value::Time(time) => time.display_text(),
            other => other.repr_text(),
        }
    }

    /// Write a value as Python's `repr` writes it. Returns the text.
    pub fn repr_text(&self) -> String {
        let joined = |items: &Shared<Value>| items.iter().map(|item| item.repr_text()).collect::<Vec<_>>().join(", ");
        match self {
            Value::Null => "None".to_string(),
            Value::Bool(true) => "True".to_string(),
            Value::Bool(false) => "False".to_string(),
            Value::Integer(value) => value.to_string(),
            Value::UnboundedInteger(value) => value.decimal_text(),
            Value::Float(value) => float_text(*value),
            Value::Text(text) => quoted_text(text),
            Value::TextWithSurrogates(points) => quoted_code_points(points),
            Value::Bytes(bytes) => quoted_bytes(bytes),
            Value::Date(date) => date.repr_text(),
            Value::DateTime(moment) => moment.repr_text(),
            Value::Time(time) => time.repr_text(),
            Value::List(items) => write_once(items, "[...]", || format!("[{}]", joined(items))),
            Value::Set(items) if items.is_empty() => "set()".to_string(),
            Value::Set(items) => format!("{{{}}}", joined(items)),
            Value::Map(entries) => write_once(entries, "{...}", || {
                let written: Vec<String> = entries.iter().map(|(key, value)| format!("{}: {}", key.repr_text(), value.repr_text())).collect();
                format!("{{{}}}", written.join(", "))
            }),
            Value::Pair(pair) => format!("({}, {})", pair.0.repr_text(), pair.1.repr_text()),
            Value::Uid(number) => format!("UID({number})"),
        }
    }
}
