//! Finds the float nearest a decimal number of any length and any exponent, rounded as Python's
//! `float` rounds it.

use std::num::ParseFloatError;

/// The largest exponent magnitude read. Any exponent past it is far outside a float's range.
const EXPONENT_LIMIT: i64 = 1_000_000_000_000_000;
/// The farthest from 1 a number's first significant digit may sit, in powers of ten, before the
/// nearest float is zero or infinite.
const SCALE_LIMIT: i64 = 400;

/// Return the float nearest a decimal number. Takes text of the form Python's float reader takes:
/// an optional sign, digits with an optional point, and an optional exponent. Returns the nearest
/// float, zero below the smallest and infinite past the largest, each with the number's sign.
pub(super) fn nearest_float(text: &str) -> Result<f64, ParseFloatError> {
    let negative = text.starts_with('-');
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, ""));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let leading_zeros = digits.len() - digits.trim_start_matches('0').len();
    let significant = digits.trim_matches('0');
    let magnitude = if significant.is_empty() {
        0.0
    } else {
        let scale = whole.len() as i64 - leading_zeros as i64 + exponent_of(exponent);
        match scale {
            scale if scale > SCALE_LIMIT => f64::INFINITY,
            scale if scale < -SCALE_LIMIT => 0.0,
            scale => format!("0.{significant}e{scale}").parse::<f64>()?,
        }
    };
    Ok(if negative { -magnitude } else { magnitude })
}

/// Read an exponent. Takes its text: an optional sign and digits, or nothing. Returns its value,
/// held within `EXPONENT_LIMIT` either side of zero.
fn exponent_of(text: &str) -> i64 {
    let negative = text.starts_with('-');
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let magnitude = digits.bytes().fold(0i64, |total, digit| (total * 10 + i64::from(digit - b'0')).min(EXPONENT_LIMIT));
    if negative { -magnitude } else { magnitude }
}
