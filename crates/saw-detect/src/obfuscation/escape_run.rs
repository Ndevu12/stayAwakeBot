//! Finds a payload at rest written as a dense run of numeric escapes, `\xNN`, `\uNNNN`, `\u{N}` or
//! octal, that decodes to random bytes.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

use super::AnalysisError;

use crate::source_text::shannon_of_points;
use crate::taint::text_places::{Compiled, compiled};

pub(super) static ESCAPE_RUN: Compiled = LazyLock::new(|| Pattern::new(r#"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}|\\[0-3][0-7]{2}){48,}"#));
pub(super) static ESCAPE_TOKEN: Compiled = LazyLock::new(|| Pattern::new(r#"\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\([0-3][0-7]{2})"#));

/// The share of a run's values that must be bytes.
const ESCAPE_BYTE_FRAC: f64 = 0.8;
const ESCAPE_MIN_ENTROPY: f64 = 4.5;
/// One past the last code point; main cannot make a character of a value at or past it.
const PAST_THE_LAST_CODE_POINT: u32 = 0x11_0000;

/// Decode an escape run to its values. Takes the run. Returns the values.
fn decoded_values(run: &str) -> Result<Vec<u32>, PatternError> {
    let mut values = Vec::new();
    for token in compiled(&ESCAPE_TOKEN)?.matches_from(run, 0) {
        let token = token?;
        let (digits, radix) = match (1..=4).find_map(|group| token.group(group).filter(|digits| !digits.is_empty()).map(|digits| (digits, group))) {
            Some((digits, 4)) => (digits, 8),
            Some((digits, _)) => (digits, 16),
            None => continue,
        };
        values.push(u32::from_str_radix(digits, radix).unwrap_or_default());
    }
    Ok(values)
}

/// Tell whether a text carries a run of forty-eight or more numeric escapes that decodes to a random
/// byte payload: most values bytes, and the decoded text high in entropy. Every run is checked. A
/// value past the last code point is an error, as main's `chr` raises on it. Takes the text.
/// Returns the answer, or why the check stopped.
pub fn has_escape_run(text: &str) -> Result<bool, AnalysisError> {
    for run in compiled(&ESCAPE_RUN)?.matches_from(text, 0) {
        let values = decoded_values(run?.as_str())?;
        if values.is_empty() {
            continue;
        }
        let bytes = values.iter().filter(|value| **value <= 0xFF).count();
        if (bytes as f64) / (values.len() as f64) < ESCAPE_BYTE_FRAC {
            continue;
        }
        if let Some(past) = values.iter().find(|value| **value >= PAST_THE_LAST_CODE_POINT) {
            return Err(AnalysisError::PastTheLastCodePoint(*past));
        }
        if shannon_of_points(values.into_iter()) >= ESCAPE_MIN_ENTROPY {
            return Ok(true);
        }
    }
    Ok(false)
}
