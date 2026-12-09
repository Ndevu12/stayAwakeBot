//! Builds dates and times from timestamps as main's SafeConstructor does.

use saw_model::data_value::{Date, DateTime, Value, timedelta_repr};

use super::super::error::YamlError;
use super::super::nodes::{NodeId, NodeValue};
use super::super::scanner::Scanned;
use super::Constructor;
use saw_model::python_text::exception::PythonException;

/// The parts of a timestamp, as main's timestamp pattern names them.
#[derive(Default)]
struct Parts<'text> {
    year: &'text str,
    month: &'text str,
    day: &'text str,
    time: Option<(&'text str, &'text str, &'text str, Option<&'text str>)>,
    zone: Option<(char, &'text str, Option<&'text str>)>,
    utc: bool,
}

fn digits<'text>(text: &'text str, lengths: &[usize]) -> Option<(&'text str, &'text str)> {
    let length = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
    let longest = lengths.iter().copied().filter(|wanted| *wanted <= length).max()?;
    Some(text.split_at(longest))
}

/// Split a timestamp into its parts, a final line feed allowed. Takes the text. Returns them, or
/// None for text that is no timestamp.
fn parts(text: &str) -> Option<Parts<'_>> {
    parse(text).or_else(|| parse(text.strip_suffix('\n')?))
}

fn parse(text: &str) -> Option<Parts<'_>> {
    let (year, rest) = digits(text, &[4])?;
    let (month, rest) = digits(rest.strip_prefix('-')?, &[1, 2])?;
    let (day, rest) = digits(rest.strip_prefix('-')?, &[1, 2])?;
    let mut found = Parts { year, month, day, ..Parts::default() };
    if rest.is_empty() {
        return Some(found);
    }
    let rest = match rest.strip_prefix(['T', 't']) {
        Some(rest) => rest,
        None => rest.strip_prefix([' ', '\t'])?.trim_start_matches([' ', '\t']),
    };
    let (hour, rest) = digits(rest, &[1, 2])?;
    let (minute, rest) = digits(rest.strip_prefix(':')?, &[2])?;
    let (second, mut rest) = digits(rest.strip_prefix(':')?, &[2])?;
    let mut fraction = None;
    if let Some(after) = rest.strip_prefix('.') {
        let length = after.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(after.len());
        fraction = Some(&after[..length]);
        rest = &after[length..];
    }
    found.time = Some((hour, minute, second, fraction));
    if rest.is_empty() {
        return Some(found);
    }
    let zone = rest.trim_start_matches([' ', '\t']);
    if zone == "Z" {
        found.utc = true;
        return Some(found);
    }
    let sign = zone.chars().next().filter(|ch| *ch == '-' || *ch == '+')?;
    let (hours, rest) = digits(&zone[1..], &[1, 2])?;
    let minutes = match rest.strip_prefix(':') {
        Some(after) if after.len() == 2 && after.bytes().all(|byte| byte.is_ascii_digit()) => Some(after),
        None if rest.is_empty() => None,
        _ => return None,
    };
    found.zone = Some((sign, hours, minutes));
    Some(found)
}

fn value_error(text: &str) -> YamlError {
    YamlError::python(PythonException::ValueError, text.to_string())
}

fn number(text: &str) -> u32 {
    text.parse().unwrap_or(0)
}

/// Check a date as Python 3.14's `datetime.date` does. Takes the year, month and day. Returns the date.
fn checked_date(year: u32, month: u32, day: u32) -> Scanned<Date> {
    if !(1..=9999).contains(&year) {
        return Err(value_error(&format!("year must be in 1..9999, not {year}")));
    }
    if !(1..=12).contains(&month) {
        return Err(value_error(&format!("month must be in 1..12, not {month}")));
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month as usize - 1];
    if !(1..=days).contains(&day) {
        return Err(value_error(&format!("day {day} must be in range 1..{days} for month {month} in year {year}")));
    }
    Ok(Date { year: year as u16, month: month as u8, day: day as u8 })
}

impl Constructor<'_> {
    pub(super) fn construct_timestamp(&mut self, node: NodeId) -> Scanned<Value> {
        self.scalar_text(node)?;
        let NodeValue::Scalar(text) = &self.nodes[node].value else {
            return Err(YamlError::python(PythonException::TypeError, "expected string or bytes-like object, got 'list'".to_string()));
        };
        let text = text.as_str().unwrap_or_default();
        let Some(found) = parts(text) else {
            return Err(YamlError::python(PythonException::AttributeError, "'NoneType' object has no attribute 'groupdict'".to_string()));
        };
        let (year, month, day) = (number(found.year), number(found.month), number(found.day));
        let Some((hour, minute, second, fraction)) = found.time else { return Ok(Value::Date(checked_date(year, month, day)?)) };
        let microsecond = fraction.filter(|digits| !digits.is_empty()).map_or(0, |digits| number(&format!("{:0<6}", &digits[..digits.len().min(6)])));
        let mut offset = found.utc.then_some(0);
        if let Some((sign, hours, minutes)) = found.zone {
            let total = (number(hours) * 60 + minutes.map_or(0, number)) as i32;
            let total = if sign == '-' { -total } else { total };
            if total.abs() >= 24 * 60 {
                let delta = timedelta_repr(i64::from(total) * 60);
                return Err(value_error(&format!("offset must be a timedelta strictly between -timedelta(hours=24) and timedelta(hours=24), not {delta}")));
            }
            offset = Some(total);
        }
        let date = checked_date(year, month, day)?;
        let (hour, minute, second) = (number(hour), number(minute), number(second));
        for (value, limit, name) in [(hour, 23, "hour"), (minute, 59, "minute"), (second, 59, "second")] {
            if value > limit {
                return Err(value_error(&format!("{name} must be in 0..{limit}, not {value}")));
            }
        }
        let moment = DateTime { date, hour: hour as u8, minute: minute as u8, second: second as u8, microsecond, utc_offset_minutes: offset };
        Ok(Value::DateTime(moment))
    }
}
