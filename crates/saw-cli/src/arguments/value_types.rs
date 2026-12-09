//! Turns option values into the numbers saw reads, as main's argument types read them.

use saw_utils::characters::is_space;
use saw_utils::numbers::{float_from_text, int_from_text};
use saw_utils::text_forms::quoted_text;
use super::Value;

/// Read a number of seconds as Python's `float` reads it. Takes the value. Returns the seconds, or
/// why it is refused.
pub fn seconds(value: &str) -> Result<Value, String> {
    let number = float_from_text(value).map_err(|_| format!("{} is not a number of seconds", quoted_text(value)))?;
    if !(number > 0.0) {
        return Err("the deadline must be more than 0 seconds".into());
    }
    Ok(Value::Number(number))
}

/// Read a number of workers, `auto` or empty for the automatic choice. Takes the value. Returns
/// the count or missing, or why it is refused.
pub fn jobs(value: &str) -> Result<Value, String> {
    let word = value.trim_matches(is_space).to_lowercase();
    if word.is_empty() || word == "auto" {
        return Ok(Value::Missing);
    }
    let count = int_from_text(&word, 10)
        .map_err(|_| format!("--jobs must be a positive integer or 'auto', got {}", quoted_text(value)))?;
    if count.is_negative() || count.to_i64() == Some(0) {
        return Err("--jobs must be >= 1 (use 1 for sequential)".into());
    }
    Ok(Value::Whole(count))
}

/// Read a whole number as Python's `int` reads one. Takes the value. Returns the number, or why it
/// is refused.
pub fn whole_number(value: &str) -> Result<Value, String> {
    int_from_text(value, 10).map(Value::Whole).map_err(|_| format!("invalid int value: {}", quoted_text(value)))
}
