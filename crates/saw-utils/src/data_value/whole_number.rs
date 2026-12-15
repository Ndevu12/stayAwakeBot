//! Reads a value into a whole number, matching Python's `int()`.

use super::Value;
use crate::numbers::{UnboundedInt, int_from_text};

impl Value {
    /// Read the value as Python's `int()` reads it. Returns the number, held at the bounds of i64,
    /// or None where `int()` raises.
    pub fn whole_number(&self) -> Option<i64> {
        match self {
            Value::Bool(on) => Some(i64::from(*on)),
            Value::Integer(number) => Some(*number),
            Value::UnboundedInteger(number) => Some(held(number)),
            Value::Float(number) if number.is_finite() => Some(number.trunc() as i64),
            Value::Text(text) => int_from_text(text, 10).ok().map(|number| held(&number)),
            Value::Bytes(bytes) if bytes.is_ascii() => int_from_text(std::str::from_utf8(bytes).ok()?, 10).ok().map(|number| held(&number)),
            _ => None,
        }
    }
}

fn held(number: &UnboundedInt) -> i64 {
    number.to_i64().unwrap_or(if number.is_negative() { i64::MIN } else { i64::MAX })
}
