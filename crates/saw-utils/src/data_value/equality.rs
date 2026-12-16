//! Compares two values by what they hold, numbers by their value whatever their type.

use super::Value;
use crate::numbers::UnboundedInt;

enum Number {
    Whole(UnboundedInt),
    Float(f64),
}

fn number_of(value: &Value) -> Option<Number> {
    match value {
        Value::Bool(flag) => Some(Number::Whole(UnboundedInt::from_i64(i64::from(*flag)))),
        Value::Integer(number) => Some(Number::Whole(UnboundedInt::from_i64(*number))),
        Value::UnboundedInteger(number) => Some(Number::Whole((**number).clone())),
        Value::Float(number) => Some(Number::Float(*number)),
        _ => None,
    }
}

fn numbers_equal(left: Number, right: Number) -> bool {
    match (left, right) {
        (Number::Whole(left), Number::Whole(right)) => left == right,
        (Number::Float(left), Number::Float(right)) => left == right,
        (Number::Whole(whole), Number::Float(float)) | (Number::Float(float), Number::Whole(whole)) => {
            UnboundedInt::from_whole_float(float).is_some_and(|float| float == whole)
        }
    }
}

impl Value {
    /// Tell whether two values are equal: numbers and flags by value, NaN never, text by its code
    /// points, lists item by item and mappings key by key.
    pub fn same_value(&self, other: &Value) -> bool {
        if let (Some(left), Some(right)) = (number_of(self), number_of(other)) {
            return numbers_equal(left, right);
        }
        if let (Some(left), Some(right)) = (self.to_surrogate_text(), other.to_surrogate_text()) {
            return left == right;
        }
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::List(left), Value::List(right)) => {
                left.len() == right.len() && left.iter().zip(right.iter()).all(|(left, right)| left.same_value(&right))
            }
            (Value::Map(left), Value::Map(right)) => {
                left.len() == right.len()
                    && left.iter().all(|(key, value)| {
                        right.iter().find(|(other_key, _)| key.same_value(other_key)).is_some_and(|(_, other)| value.same_value(&other))
                    })
            }
            _ => false,
        }
    }
}
