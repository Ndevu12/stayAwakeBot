//! Builds the record of each editor setting saw changed and the literal it held before.

use saw_utils::data_value::Value;

/// Build the record of one change: the settings file, the key, the keys that lead to the value and
/// the literal it held before.
pub fn change(path: Value, key: &str, at: &[String], was: Option<&str>) -> Value {
    Value::map(vec![
        (Value::plain_text("path"), path),
        (Value::plain_text("key"), Value::plain_text(key)),
        (Value::plain_text("at"), Value::list(at.iter().map(|name| Value::plain_text(name)).collect())),
        (Value::plain_text("was"), was.map_or(Value::Null, Value::plain_text)),
    ])
}
