//! Builds the record of each editor setting saw changed and the literal it held before.

use saw_utils::data_value::Value;

fn text(word: &str) -> Value {
    Value::Text(word.into())
}

/// Build the record of one change: the settings file, the key, the keys that lead to the value and
/// the literal it held before.
pub fn change(path: Value, key: &str, at: &[String], was: Option<&str>) -> Value {
    Value::map(vec![
        (text("path"), path),
        (text("key"), text(key)),
        (text("at"), Value::list(at.iter().map(|name| text(name)).collect())),
        (text("was"), was.map_or(Value::Null, text)),
    ])
}
