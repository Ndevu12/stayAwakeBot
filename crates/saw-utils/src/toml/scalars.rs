//! Reads TOML dates, times and numbers with tomllib's own patterns, as its `_re` module does.

use std::sync::LazyLock;

use crate::data_value::{Date, DateTime, Time, Value};
use crate::numbers::{float_from_text, int_from_text};
use crate::patterns::{Pattern, PatternError};
use crate::read_error::ReadErrorKind;

use super::TomlError;
use super::reader::{Parsed, Reader};
use super::tables::Item;

const TIME_OF_DAY: &str = r"([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{1,6})[0-9]*)?";

static NUMBER: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r"0(?:x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|b[01](?:_?[01])*|o[0-7](?:_?[0-7])*)",
        r"|[+-]?(?:0|[1-9](?:_?[0-9])*)(?P<floatpart>(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?)",
    ))
});
static LOCAL_TIME: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(TIME_OF_DAY));
static DATE_TIME: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(&format!(r"([0-9]{{4}})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])(?:[Tt ]{TIME_OF_DAY}(?:([Zz])|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))?)?"))
});

/// Name a pattern that would not build or search, as a reader error. Takes why. Returns the error.
fn pattern_failed(error: &PatternError) -> TomlError {
    TomlError::Raised { exception: ReadErrorKind::BeyondSawLimit, text: error.to_string() }
}

/// Tell whether a day exists, as `datetime.date` checks it. Takes the year, month and day.
/// Returns the answer.
fn is_real_date(year: u32, month: u32, day: u32) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    (1..=9999).contains(&year) && (1..=12).contains(&month) && (1..=days[month as usize - 1]).contains(&day)
}

/// Read microseconds as tomllib does: up to six digits, padded on the right. Takes the digits.
/// Returns the microseconds.
fn microseconds(digits: Option<&str>) -> u32 {
    digits.filter(|digits| !digits.is_empty()).map_or(0, |digits| format!("{digits:0<6}").parse().unwrap_or(0))
}

/// Read a matched group of digits. Takes the group. Returns its number.
fn digits(group: Option<&str>) -> u32 {
    group.and_then(|digits| digits.parse().ok()).unwrap_or(0)
}

impl Reader<'_> {
    /// Read a date, a date and time, a local time or a number at a position, in tomllib's order.
    /// Takes the position. Returns the position after it and the value, or None when none starts
    /// there.
    pub fn date_or_time(&self, position: usize) -> Parsed<Option<(usize, Item)>> {
        let pattern = |pattern: &'static LazyLock<Result<Pattern, PatternError>>| pattern.as_ref().map_err(pattern_failed);
        if let Some(found) = pattern(&DATE_TIME)?.match_at(self.source, position).map_err(|error| pattern_failed(&error))? {
            self.call_leaf()?;
            let (year, month, day) = (digits(found.group(1)), digits(found.group(2)), digits(found.group(3)));
            if !is_real_date(year, month, day) {
                return self.refused("Invalid date or datetime", position);
            }
            let date = Date { year: year as u16, month: month as u8, day: day as u8 };
            let value = match found.group(4) {
                None => Value::Date(date),
                Some(hour) => {
                    let offset = match (found.group(8), found.group(9)) {
                        (_, Some(sign)) => {
                            let minutes = (digits(found.group(10)) * 60 + digits(found.group(11))) as i32;
                            Some(if sign == "-" { -minutes } else { minutes })
                        }
                        (Some(_), None) => Some(0),
                        (None, None) => None,
                    };
                    let (hour, minute, second) = (digits(Some(hour)) as u8, digits(found.group(5)) as u8, digits(found.group(6)) as u8);
                    Value::DateTime(DateTime { date, hour, minute, second, microsecond: microseconds(found.group(7)), utc_offset_minutes: offset })
                }
            };
            return Ok(Some((found.end(), Item::Scalar(value))));
        }
        if let Some(found) = pattern(&LOCAL_TIME)?.match_at(self.source, position).map_err(|error| pattern_failed(&error))? {
            self.call_leaf()?;
            let time = Time {
                hour: digits(found.group(1)) as u8,
                minute: digits(found.group(2)) as u8,
                second: digits(found.group(3)) as u8,
                microsecond: microseconds(found.group(4)),
            };
            return Ok(Some((found.end(), Item::Scalar(Value::Time(time)))));
        }
        if let Some(found) = pattern(&NUMBER)?.match_at(self.source, position).map_err(|error| pattern_failed(&error))? {
            self.call_leaf()?;
            let text = &self.source[found.start()..found.end()];
            let value = if found.group(1).is_some_and(|part| !part.is_empty()) {
                Value::Float(float_from_text(text).map_err(|error| value_error(error.message(text)))?)
            } else {
                let base = match text.get(..2) {
                    Some("0x") => 16,
                    Some("0o") => 8,
                    Some("0b") => 2,
                    _ => 10,
                };
                Value::integer(int_from_text(text, base).map_err(|error| value_error(error.message(text)))?)
            };
            return Ok(Some((found.end(), Item::Scalar(value))));
        }
        Ok(None)
    }
}

/// Name the ValueError Python's `int` or `float` raises. Takes its text. Returns the error.
fn value_error(text: String) -> TomlError {
    TomlError::Raised { exception: ReadErrorKind::ValueError, text }
}
