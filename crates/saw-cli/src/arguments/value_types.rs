//! Turns option values into the numbers saw reads.

use super::Value;

/// Read a number of seconds. Takes the value. Returns the seconds, or why it is refused.
pub fn seconds(value: &str) -> Result<Value, String> {
    let number: f64 = value.trim().parse().map_err(|_| format!("'{value}' is not a number of seconds"))?;
    if !(number > 0.0) {
        return Err("the deadline must be more than 0 seconds".into());
    }
    Ok(Value::Number(number))
}

/// Read a number of workers, `auto` or empty for the automatic choice. Takes the value. Returns
/// the count or missing, or why it is refused.
pub fn jobs(value: &str) -> Result<Value, String> {
    let word = value.trim().to_lowercase();
    if word.is_empty() || word == "auto" {
        return Ok(Value::Missing);
    }
    let count: i64 = word.parse().map_err(|_| format!("--jobs must be a positive integer or 'auto', got '{value}'"))?;
    if count < 1 {
        return Err("--jobs must be >= 1 (use 1 for sequential)".into());
    }
    Ok(Value::Whole(count))
}
