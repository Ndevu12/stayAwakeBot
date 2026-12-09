//! Reads one config setting as main reads it: a switch, a whole number or a set of folder names.

use std::collections::BTreeSet;

use saw_utils::characters::{is_space, lowercase};
use saw_utils::data_value::Value;
use saw_utils::numbers::{UnboundedInt, int_from_text};

/// Read a switch, where a quoted "false", "no", "off" or "0" is off. Takes the value and what an
/// absent or unrecognised value means. Returns the switch.
pub(super) fn switch(value: Option<&Value>, default: bool) -> bool {
    match value {
        None | Some(Value::Null) => default,
        Some(Value::Bool(on)) => *on,
        Some(Value::Integer(number)) => *number != 0,
        Some(Value::UnboundedInteger(_)) => true,
        Some(Value::Float(number)) => *number != 0.0,
        Some(Value::Text(text)) => match folded(text).as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" | "" => false,
            _ => default,
        },
        Some(_) => default,
    }
}

/// Read a whole number as main's `int()` reads a setting. Takes the value. Returns the number,
/// held at the bounds of i64, or None where main stops with an error.
pub(super) fn whole_number(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(on) => Some(i64::from(*on)),
        Value::Integer(number) => Some(*number),
        Value::UnboundedInteger(number) => Some(held(number)),
        Value::Float(number) if number.is_finite() => Some(number.trunc() as i64),
        Value::Text(text) => int_from_text(text, 10).ok().map(|number| held(&number)),
        Value::Bytes(bytes) if bytes.is_ascii() => int_from_text(std::str::from_utf8(bytes).ok()?, 10).ok().map(|number| held(&number)),
        _ => None,
    }
}

/// Read a worker count. Takes the value. Returns the count, at least one, or None for as many as
/// the machine allows: absent, "auto", empty or not a number. Returns an error for an infinite
/// number, where main stops.
pub(super) fn worker_count(value: Option<&Value>) -> Result<Option<u64>, ()> {
    let Some(value) = value.filter(|value| !matches!(value, Value::Null)) else { return Ok(None) };
    if let Value::Text(text) = value
        && matches!(folded(text).as_str(), "auto" | "")
    {
        return Ok(None);
    }
    if matches!(value, Value::Float(number) if number.is_infinite()) {
        return Err(());
    }
    Ok(whole_number(value).map(|count| count.max(1) as u64))
}

/// Read a set of folder names as main's `set()` reads a setting: the items of a list or set, the
/// keys of a mapping, the characters of a text. Takes the value. Returns the names, or None where
/// main stops with an error. An item that is not a text names no folder and is left out.
pub(super) fn folder_names(value: &Value) -> Option<BTreeSet<String>> {
    let named = |items: Vec<Value>| -> Option<BTreeSet<String>> {
        if items.iter().any(|item| matches!(item, Value::List(_) | Value::Map(_) | Value::Set(_))) {
            return None;
        }
        Some(items.iter().filter_map(|item| item.as_text().map(str::to_string)).collect())
    };
    match value {
        Value::List(items) | Value::Set(items) => named(items.iter().collect()),
        Value::Map(entries) => named(entries.iter().map(|(key, _)| key).collect()),
        Value::Text(text) => Some(text.chars().map(String::from).collect()),
        Value::TextWithSurrogates(points) => Some(points.iter().filter_map(|point| char::from_u32(*point)).map(String::from).collect()),
        Value::Bytes(_) => Some(BTreeSet::new()),
        _ => None,
    }
}

fn folded(text: &str) -> String {
    text.trim_matches(is_space).chars().map(lowercase).collect()
}

fn held(number: &UnboundedInt) -> i64 {
    number.to_i64().unwrap_or(if number.is_negative() { i64::MIN } else { i64::MAX })
}
