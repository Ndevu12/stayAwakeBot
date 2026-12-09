//! Turns option values into the numbers saw reads.

use saw_utils::text_forms::quoted_text;
use super::Value;

/// Read a number of seconds. Takes the value. Returns the seconds, or why it is refused.
pub fn seconds(value: &str) -> Result<Value, String> {
    let number: f64 = value.trim().parse().map_err(|_| format!("{} is not a number of seconds", quoted_text(value)))?;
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
    let count: i64 = word.parse().map_err(|_| format!("--jobs must be a positive integer or 'auto', got {}", quoted_text(value)))?;
    if count < 1 {
        return Err("--jobs must be >= 1 (use 1 for sequential)".into());
    }
    Ok(Value::Whole(count))
}

/// Read a whole number as Python's `int` reads one: surrounding spaces, a sign and underscores
/// between digits are accepted. Takes the value. Returns the number, or why it is refused.
pub fn whole_number(value: &str) -> Result<Value, String> {
    let refused = || format!("invalid int value: {}", quoted_text(value));
    let trimmed = value.trim();
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let well_formed = !digits.is_empty()
        && digits.split('_').all(|group| !group.is_empty() && group.chars().all(|c| c.is_ascii_digit()));
    if !well_formed {
        return Err(refused());
    }
    let magnitude: i64 = digits.replace('_', "").parse().map_err(|_| refused())?;
    Ok(Value::Whole(if negative { -magnitude } else { magnitude }))
}
