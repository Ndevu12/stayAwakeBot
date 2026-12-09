//! Writes a value as Python's `str` and `repr` write it.

use super::shared::write_once;
use super::{Shared, Value, python_float, python_text_repr};

impl Value {
    /// Write a value as Python's `str` writes it. Returns the text.
    pub fn python_str(&self) -> String {
        match self {
            Value::Text(text) => text.clone(),
            Value::TextWithSurrogates(points) => points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect(),
            Value::Date(date) => date.python_str(),
            Value::DateTime(moment) => moment.python_str(),
            other => other.python_repr(),
        }
    }

    /// Write a value as Python's `repr` writes it. Returns the text.
    pub fn python_repr(&self) -> String {
        let joined = |items: &Shared<Value>| items.iter().map(|item| item.python_repr()).collect::<Vec<_>>().join(", ");
        match self {
            Value::Null => "None".to_string(),
            Value::Bool(true) => "True".to_string(),
            Value::Bool(false) => "False".to_string(),
            Value::Integer(value) => value.to_string(),
            Value::UnboundedInteger(value) => value.decimal_text(),
            Value::Float(value) => python_float(*value),
            Value::Text(text) => python_text_repr(text),
            Value::TextWithSurrogates(_) => python_text_repr(&self.python_str()),
            Value::Bytes(bytes) => python_bytes_repr(bytes),
            Value::Date(date) => date.python_repr(),
            Value::DateTime(moment) => moment.python_repr(),
            Value::List(items) => write_once(items, "[...]", || format!("[{}]", joined(items))),
            Value::Set(items) if items.is_empty() => "set()".to_string(),
            Value::Set(items) => format!("{{{}}}", joined(items)),
            Value::Map(entries) => write_once(entries, "{...}", || {
                let written: Vec<String> = entries.iter().map(|(key, value)| format!("{}: {}", key.python_repr(), value.python_repr())).collect();
                format!("{{{}}}", written.join(", "))
            }),
            Value::Pair(pair) => format!("({}, {})", pair.0.python_repr(), pair.1.python_repr()),
        }
    }
}

/// Write bytes as Python's `repr` writes them. Takes the bytes. Returns the text.
fn python_bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') { '"' } else { '\'' };
    let mut written = format!("b{quote}");
    for byte in bytes {
        match *byte {
            b'\\' => written.push_str("\\\\"),
            b'\t' => written.push_str("\\t"),
            b'\n' => written.push_str("\\n"),
            b'\r' => written.push_str("\\r"),
            byte if char::from(byte) == quote => {
                written.push('\\');
                written.push(quote);
            }
            byte if !(0x20..0x7f).contains(&byte) => written.push_str(&format!("\\x{byte:02x}")),
            byte => written.push(char::from(byte)),
        }
    }
    written.push(quote);
    written
}
