//! Writes a data value as JSON in main's `json.dumps(value)` layout.

use crate::data_value::{Shared, Value};
use crate::json::quoting::{quoted, quoted_code_points};
use crate::json::writing::json_float_text;

enum Open {
    List(Shared<Value>, usize),
    Map(Shared<(Value, Value)>, usize),
}

/// Write a value as `json.dumps(value)` writes it: on one line, items parted by `", "` and keys by
/// `": "`, every character past printable ASCII escaped, a lone surrogate included. Takes the
/// value. Returns the text, or None for a value `json.dumps` refuses: bytes, a set, a date, a pair,
/// or a mapping key that is none of text, a number, a bool and null.
pub fn dumps(value: &Value) -> Option<String> {
    let mut written = String::new();
    let mut open: Vec<Open> = Vec::new();
    let mut next = Some(value.clone());
    loop {
        match next.take() {
            Some(Value::List(items)) => {
                written.push('[');
                open.push(Open::List(items, 0));
            }
            Some(Value::Map(entries)) => {
                written.push('{');
                open.push(Open::Map(entries, 0));
            }
            Some(other) => written.push_str(&scalar(&other)?),
            None => {}
        }
        let Some(innermost) = open.last_mut() else { return Some(written) };
        match innermost {
            Open::List(items, index) if *index == items.len() => {
                written.push(']');
                open.pop();
            }
            Open::Map(entries, index) if *index == entries.len() => {
                written.push('}');
                open.pop();
            }
            Open::List(items, index) => {
                if *index > 0 {
                    written.push_str(", ");
                }
                next = items.get(*index);
                *index += 1;
            }
            Open::Map(entries, index) => {
                if *index > 0 {
                    written.push_str(", ");
                }
                let (key, value) = entries.get(*index)?;
                *index += 1;
                written.push_str(&key_text(&key)?);
                written.push_str(": ");
                next = Some(value);
            }
        }
    }
}

/// Write a value as `json.dumps(value, sort_keys=True)` writes it: each mapping's keys in code-point
/// order, none for a value `json.dumps` refuses.
pub fn dumps_with_sorted_keys(value: &Value) -> Option<String> {
    dumps(&with_sorted_keys(value)?)
}

fn with_sorted_keys(value: &Value) -> Option<Value> {
    match value {
        Value::List(items) => Some(Value::list(items.iter().map(|item| with_sorted_keys(&item)).collect::<Option<Vec<_>>>()?)),
        Value::Map(entries) => {
            let mut sorted = Vec::new();
            for (key, item) in entries.iter() {
                sorted.push((key.to_surrogate_text()?.code_points(), key, with_sorted_keys(&item)?));
            }
            sorted.sort_by(|first, second| first.0.cmp(&second.0));
            Some(Value::map(sorted.into_iter().map(|(_, key, item)| (key, item)).collect()))
        }
        other => Some(other.clone()),
    }
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".to_string()),
        Value::Bool(true) => Some("true".to_string()),
        Value::Bool(false) => Some("false".to_string()),
        Value::Integer(number) => Some(number.to_string()),
        Value::UnboundedInteger(number) => Some(number.decimal_text()),
        Value::Float(number) => Some(json_float_text(*number)),
        _ => text(value),
    }
}

fn key_text(key: &Value) -> Option<String> {
    match key {
        Value::Null | Value::Bool(_) | Value::Integer(_) | Value::UnboundedInteger(_) | Value::Float(_) => Some(quoted(&scalar(key)?, true)),
        _ => text(key),
    }
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::Text(words) => Some(quoted(words, true)),
        Value::TextWithSurrogates(points) => Some(quoted_code_points(points, true)),
        _ => None,
    }
}
