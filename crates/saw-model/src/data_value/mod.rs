//! A value read from a YAML or JSON document, holding every type main's loaders give: mappings in
//! the order written, and an alias the same shared value as its anchor.

use std::rc::Rc;

use crate::python_text::numbers::UnboundedInt;
use crate::python_text::surrogate_text::SurrogateText;

mod document;
mod python_repr;
mod serialization;
mod shared;
mod times;

pub use document::{Document, documents_in_memory};
pub use shared::{Element, Shared};
pub use times::{Date, DateTime, timedelta_repr};

/// A value read from a document.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Integer(i64),
    UnboundedInteger(Rc<UnboundedInt>),
    Float(f64),
    Text(String),
    TextWithSurrogates(Rc<[u32]>),
    Bytes(Rc<[u8]>),
    Date(Date),
    DateTime(DateTime),
    List(Shared<Value>),
    Map(Shared<(Value, Value)>),
    Set(Shared<Value>),
    Pair(Rc<(Value, Value)>),
}

impl Value {
    /// Build a list. Takes its items. Returns the value.
    pub fn list(items: Vec<Value>) -> Value {
        Value::List(Shared::filled(items))
    }

    /// Build a mapping. Takes its entries. Returns the value.
    pub fn map(entries: Vec<(Value, Value)>) -> Value {
        Value::Map(Shared::filled(entries))
    }

    /// Build text. Takes it. Returns the value, text with surrogates when Rust text cannot hold it.
    pub fn text(text: SurrogateText) -> Value {
        match text {
            SurrogateText::Text(text) => Value::Text(text),
            SurrogateText::CodePoints(points) => Value::TextWithSurrogates(points.into()),
        }
    }

    /// Build an integer of any size. Takes it. Returns the value, a machine integer when it fits.
    pub fn integer(number: UnboundedInt) -> Value {
        number.to_i64().map_or_else(|| Value::UnboundedInteger(Rc::new(number)), Value::Integer)
    }

    /// Return the text a value holds. Returns it, or None when the value is not text Rust can hold.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Return the text any Python str holds, each lone surrogate written as U+FFFD. Returns it, or
    /// None for a value of another type.
    pub fn as_text_replacing_surrogates(&self) -> Option<String> {
        match self {
            Value::Text(text) => Some(text.clone()),
            Value::TextWithSurrogates(points) => Some(points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect()),
            _ => None,
        }
    }

    /// Return the entries of a mapping. Returns them, or None when the value is not a mapping.
    pub fn as_map(&self) -> Option<&Shared<(Value, Value)>> {
        match self {
            Value::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Return the items of a list. Returns them, or None when the value is not a list.
    pub fn as_list(&self) -> Option<&Shared<Value>> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    /// Return the value a mapping holds under a text key. Takes the key. Returns the value, or
    /// None when the value is not a mapping or holds no such key.
    pub fn get(&self, key: &str) -> Option<Value> {
        self.as_map()?.iter().find(|(name, _)| name.as_text() == Some(key)).map(|(_, value)| value)
    }

    /// Tell whether a value counts as true in a condition: not null, false, zero or empty. Returns
    /// the answer.
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Integer(value) => *value != 0,
            Value::Float(value) => *value != 0.0,
            Value::Text(text) => !text.is_empty(),
            Value::TextWithSurrogates(points) => !points.is_empty(),
            Value::Bytes(bytes) => !bytes.is_empty(),
            Value::List(items) | Value::Set(items) => !items.is_empty(),
            Value::Map(entries) => !entries.is_empty(),
            Value::UnboundedInteger(_) | Value::Date(_) | Value::DateTime(_) | Value::Pair(_) => true,
        }
    }
}

/// Write a float as Python's `repr` writes it. Takes the float. Returns the text.
fn python_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let written = format!("{value:?}");
    if written.contains('e') && !written.contains("e-") {
        return written.replacen('e', "e+", 1);
    }
    written
}

/// Write text as Python's `repr` writes a string. Takes the text. Returns the quoted text.
pub fn python_text_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut written = String::from(quote);
    for ch in text.chars() {
        match ch {
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\r' => written.push_str("\\r"),
            '\t' => written.push_str("\\t"),
            ch if ch == quote => {
                written.push('\\');
                written.push(ch);
            }
            ch if (ch as u32) < 0x20 || ch as u32 == 0x7f => written.push_str(&format!("\\x{:02x}", ch as u32)),
            ch => written.push(ch),
        }
    }
    written.push(quote);
    written
}
