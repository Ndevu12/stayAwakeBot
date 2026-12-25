//! A value read from a YAML, JSON or TOML document, holding every type main's loaders give: mappings in
//! the order written, and an alias the same shared value as its anchor.

use std::rc::Rc;

use crate::numbers::UnboundedInt;
use crate::encodings::surrogate_text::{SurrogateStr, SurrogateText, replacing_surrogates};

mod exact_form;
mod document;
mod equality;
mod release;
mod repr;
mod serialization;
mod shared;
mod times;
mod whole_number;
mod listed_names;

pub use document::{Document, documents_in_memory};
pub use shared::{Element, Shared};
pub use times::{Date, DateTime, Time, timedelta_repr};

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
    Time(Time),
    List(Shared<Value>),
    Map(Shared<(Value, Value)>),
    Set(Shared<Value>),
    Pair(Rc<(Value, Value)>),
    /// A key archiver's object reference, which only a binary property list holds.
    Uid(u64),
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

    /// Build text from Rust text.
    pub fn plain_text(text: &str) -> Value {
        Value::Text(text.to_string())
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

    /// Return the text any Python str holds. Returns it with its lone surrogates, or None for a
    /// value of another type.
    pub fn to_surrogate_text(&self) -> Option<SurrogateText> {
        match self {
            Value::Text(text) => Some(SurrogateText::Text(text.clone())),
            Value::TextWithSurrogates(points) => Some(SurrogateText::CodePoints(points.to_vec())),
            _ => None,
        }
    }

    /// Return the text any Python str holds, each lone surrogate written as U+FFFD. Returns it, or
    /// None for a value of another type.
    pub fn as_text_replacing_surrogates(&self) -> Option<String> {
        match self {
            Value::Text(text) => Some(text.clone()),
            Value::TextWithSurrogates(points) => Some(replacing_surrogates(points)),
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
        self.get_by(SurrogateStr::Text(key))
    }

    /// Return the value a mapping holds under a text key, lone surrogates and all. Takes the key.
    /// Returns the value, or None for a value that is not a mapping or a key it does not hold.
    pub fn get_by(&self, key: SurrogateStr<'_>) -> Option<Value> {
        let named = |name: &Value| match name {
            Value::Text(name) => key.is(name),
            Value::TextWithSurrogates(points) => key.points().eq(points.iter().copied()),
            _ => false,
        };
        self.as_map()?.iter().find(|(name, _)| named(name)).map(|(_, value)| value)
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
            Value::UnboundedInteger(_) | Value::Date(_) | Value::DateTime(_) | Value::Time(_) | Value::Pair(_) | Value::Uid(_) => true,
        }
    }
}
