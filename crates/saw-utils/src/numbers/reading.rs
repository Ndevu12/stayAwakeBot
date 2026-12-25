//! Reads numbers from text as Python's `int` and `float` read them.

use crate::text_forms::quoted_text;
use super::UnboundedInt;
use super::nearest_float::nearest_float;
use crate::characters::{decimal_value, is_space};

const MAX_DECIMAL_DIGITS: usize = 4300;

/// Why Python's `int` or `float` refuses a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NumberReadingError {
    InvalidInt { base: u32 },
    TooManyDigits { digits: usize },
    InvalidFloat,
}

impl NumberReadingError {
    /// Write the ValueError text Python raises. Takes the text that was read. Returns the text.
    pub fn message(&self, text: &str) -> String {
        match self {
            NumberReadingError::InvalidInt { base } => {
                format!("invalid literal for int() with base {base}: {}", quoted_text(text).chars().take(200).collect::<String>())
            }
            NumberReadingError::TooManyDigits { digits } => format!(
                "Exceeds the limit ({MAX_DECIMAL_DIGITS} digits) for integer string conversion: value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
            ),
            NumberReadingError::InvalidFloat => format!("could not convert string to float: {}", quoted_text(text)),
        }
    }
}

/// Read an integer as Python's `int(text, base)` reads it. Takes the text and the base: 2, 8,
/// 10 or 16. Returns the integer, or why Python refuses the text.
pub fn int_from_text(text: &str, base: u32) -> Result<UnboundedInt, NumberReadingError> {
    let invalid = || NumberReadingError::InvalidInt { base };
    let ascii = ascii_form(text);
    let mut rest = ascii.trim_start_matches(is_ascii_space);
    let negative = rest.starts_with('-');
    rest = rest.strip_prefix(['+', '-']).unwrap_or(rest);
    let prefix = match base {
        16 => Some(['x', 'X']),
        8 => Some(['o', 'O']),
        2 => Some(['b', 'B']),
        _ => None,
    };
    if let Some(letters) = prefix {
        if let Some(after) = rest.strip_prefix('0').and_then(|after| after.strip_prefix(letters)) {
            rest = after.strip_prefix('_').unwrap_or(after);
        }
    }
    if rest.starts_with('_') {
        return Err(invalid());
    }
    let mut digits = Vec::new();
    let mut previous = ' ';
    let mut consumed = 0;
    for ch in rest.chars() {
        if ch == '_' {
            if previous == '_' {
                break;
            }
        } else if let Some(value) = ch.to_digit(36).filter(|value| *value < base) {
            digits.push(value);
        } else {
            break;
        }
        previous = ch;
        consumed += 1;
    }
    if base == 10 && digits.len() > MAX_DECIMAL_DIGITS {
        return Err(NumberReadingError::TooManyDigits { digits: digits.len() });
    }
    let trailing = &rest[consumed..];
    if digits.is_empty() || previous == '_' || !trailing.trim_start_matches(is_ascii_space).is_empty() {
        return Err(invalid());
    }
    let magnitude = match base {
        2 => UnboundedInt::from_power_of_two_digits(&digits, 1),
        8 => UnboundedInt::from_power_of_two_digits(&digits, 3),
        16 => UnboundedInt::from_power_of_two_digits(&digits, 4),
        _ => digits.iter().fold(UnboundedInt::default(), |total, digit| total.times_small_plus(base, *digit)),
    };
    Ok(if negative { magnitude.negated() } else { magnitude })
}

/// Read a number as Python's `float(text)` reads it. Takes the text. Returns the number, or the
/// why Python refuses the text.
pub fn float_from_text(text: &str) -> Result<f64, NumberReadingError> {
    let invalid = || NumberReadingError::InvalidFloat;
    let ascii = ascii_form(text);
    let trimmed = ascii.trim_matches(is_ascii_space);
    let mut written = String::with_capacity(trimmed.len());
    let mut previous = '\0';
    for ch in trimmed.chars() {
        if ch == '_' {
            if !previous.is_ascii_digit() {
                return Err(invalid());
            }
        } else {
            if previous == '_' && !ch.is_ascii_digit() {
                return Err(invalid());
            }
            written.push(ch);
        }
        previous = ch;
    }
    if previous == '_' || !is_float_form(&written) {
        return Err(invalid());
    }
    if written.trim_start_matches(['+', '-']).starts_with(|ch: char| ch.is_ascii_alphabetic()) {
        return written.parse::<f64>().map_err(|_| invalid());
    }
    nearest_float(&written).map_err(|_| invalid())
}

/// Tell whether text has the form Python's float reader takes: a decimal number with an
/// optional exponent, or inf, infinity or nan in any case, each with an optional sign. Takes the
/// text. Returns the answer.
fn is_float_form(text: &str) -> bool {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    if ["inf", "infinity", "nan"].iter().any(|word| unsigned.eq_ignore_ascii_case(word)) {
        return true;
    }
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (&unsigned[..at], Some(&unsigned[at + 1..])),
        None => (unsigned, None),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits_only = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    let mantissa_ok = digits_only(whole) && digits_only(fraction) && !(whole.is_empty() && fraction.is_empty());
    let exponent_ok = exponent.is_none_or(|exponent| {
        let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        !digits.is_empty() && digits_only(digits)
    });
    mantissa_ok && exponent_ok
}

/// Tell whether a character is one Python's number readers strip: space, tab, line feed,
/// vertical tab, form feed or carriage return. Takes it. Returns the answer.
fn is_ascii_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// Write text in the ASCII form Python's number readers read: a character below 127 kept, a
/// space past it written ' ', a decimal digit past it written as its ASCII digit. Takes the text.
/// Returns the ASCII form, cut after a '?' at the first character past 127 that is neither.
fn ascii_form(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    for ch in text.chars() {
        if (ch as u32) < 127 {
            written.push(ch);
        } else if is_space(ch) {
            written.push(' ');
        } else if let Some(digit) = decimal_value(ch).and_then(|value| char::from_digit(value, 10)) {
            written.push(digit);
        } else {
            written.push('?');
            break;
        }
    }
    written
}
