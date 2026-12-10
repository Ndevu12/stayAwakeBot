//! Reads a time written in ISO 8601 as CPython 3.14.11's C `datetime.fromisoformat` reads it, byte by
//! byte over the text's UTF-8 form, and counts the whole days since it as main counts a database's
//! age.

use saw_utils::data_value::Value;

use super::calendar::{days_in_month, days_of, iso_week_date};
use super::values::text_of;

const MICROSECONDS_PER_DAY: i128 = 86_400_000_000;

/// The moment an age is counted to: microseconds since 1970-01-01 UTC, and the local offset from
/// UTC in seconds that a time written without one is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    pub utc_microseconds: i128,
    pub local_offset_seconds: i64,
}

/// A time as `fromisoformat` reads it: days since 1970-01-01 of its own calendar, microseconds into
/// that day, and its offset from UTC in microseconds when it names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoTime {
    pub days: i64,
    pub microseconds: i64,
    pub offset_microseconds: Option<i64>,
}

/// Count the whole days from a written time to now, as main counts a database's age. Takes the
/// manifest's `generated_at` field and now. Returns the days, at least zero, or None when the
/// field is false or not a time `fromisoformat` reads.
pub fn age_days(generated_at: &Value, now: &Now) -> Option<i64> {
    if !generated_at.is_truthy() {
        return None;
    }
    let time = from_iso_format(&text_of(generated_at).code_points())?;
    let then = i128::from(time.days) * MICROSECONDS_PER_DAY + i128::from(time.microseconds) - i128::from(time.offset_microseconds.unwrap_or(0));
    let now = match time.offset_microseconds {
        Some(_) => now.utc_microseconds,
        None => now.utc_microseconds + i128::from(now.local_offset_seconds) * 1_000_000,
    };
    i64::try_from((now - then).div_euclid(MICROSECONDS_PER_DAY)).ok().map(|days| days.max(0))
}

/// Return the byte at a position as C reads its NUL-terminated string: zero past the end.
fn byte(text: &[u8], at: usize) -> u8 {
    text.get(at).copied().unwrap_or(0)
}

/// Read exactly `count` ASCII digits, as C's `parse_digits` does. Takes the bytes and where to
/// start. Returns the number and where it ends, or None.
fn digits(text: &[u8], at: usize, count: usize) -> Option<(i64, usize)> {
    let mut number = 0;
    for offset in 0..count {
        let digit = byte(text, at + offset).wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        number = number * 10 + i64::from(digit);
    }
    Some((number, at + count))
}

/// Find where the date ends, as C's `_find_isoformat_datetime_separator` does. Takes the bytes,
/// at least seven. Returns the position, or -1 for a string it refuses.
fn separator_at(text: &[u8]) -> i64 {
    let length = text.len();
    if length == 7 {
        return 7;
    }
    if byte(text, 4) == b'-' {
        if byte(text, 5) != b'W' {
            return 10;
        }
        if length > 8 && byte(text, 8) == b'-' {
            if length == 9 {
                return -1;
            }
            return if length > 10 && byte(text, 10).is_ascii_digit() { 8 } else { 10 };
        }
        return 8;
    }
    if byte(text, 4) != b'W' {
        return 8;
    }
    let end = 7 + text.get(7..).unwrap_or(&[]).iter().take_while(|point| point.is_ascii_digit()).count();
    if end < 9 { end as i64 } else if end % 2 == 0 { 7 } else { 8 }
}

/// Read the date part as C's `parse_isoformat_date` does. Takes the bytes and where the separator
/// was found. Returns the year, month and day, unchecked against the calendar, or None, also when
/// the date does not end exactly at the separator.
fn date(text: &[u8], length: usize) -> Option<(i64, i64, i64)> {
    let (year, mut at) = digits(text, 0, 4)?;
    let uses_separator = byte(text, at) == b'-';
    at += usize::from(uses_separator);
    let past_dash = |at: usize| (!uses_separator || byte(text, at) == b'-').then_some(at + usize::from(uses_separator));
    if byte(text, at) == b'W' {
        let (week, mut after) = digits(text, at + 1, 2)?;
        let mut day = 1;
        if after < length {
            (day, after) = digits(text, past_dash(after)?, 1)?;
        }
        return if after == length { iso_week_date(year, week, day) } else { None };
    }
    let (month, after) = digits(text, at, 2)?;
    let (day, after) = digits(text, past_dash(after)?, 2)?;
    (after == length).then_some((year, month, day))
}

/// Read hours, minutes, seconds and a fraction, as C's `parse_hh_mm_ss_ff` does. Takes the bytes
/// and where the part starts and ends. Returns the four numbers and whether anything but the end
/// of the string follows them, or None.
fn clock(text: &[u8], start: usize, end: usize) -> Option<([i64; 4], bool)> {
    let mut parts = [0i64; 4];
    let mut at = start;
    let mut has_separator = true;
    for (index, part) in parts.iter_mut().take(3).enumerate() {
        let (number, after) = digits(text, at, 2)?;
        *part = number;
        let mark = byte(text, after);
        at = after + 1;
        if index == 0 {
            has_separator = mark == b':';
        }
        if mark == b'.' || mark == b',' {
            if index < 2 || at >= end {
                return None;
            }
            break;
        } else if at >= end {
            return Some((parts, mark != 0));
        } else if has_separator && mark == b':' {
            if index == 2 {
                return None;
            }
        } else if !has_separator {
            at -= 1;
        } else {
            return None;
        }
    }
    let taken = (end - at).min(6);
    let (fraction, mut after) = digits(text, at, taken)?;
    parts[3] = fraction * 10i64.pow(u32::try_from(6 - taken).ok()?);
    while byte(text, after).is_ascii_digit() {
        after += 1;
    }
    Some((parts, byte(text, after) != 0))
}

/// Read the time part and its offset, as C's `parse_isoformat_time` does. Takes the bytes and
/// where the part starts. Returns hours, minutes, seconds, microseconds and the offset in
/// microseconds when one is written, or None.
fn time(text: &[u8], start: usize) -> Option<([i64; 4], Option<i64>)> {
    let end = text.len();
    let mut zone = start;
    while !matches!(byte(text, zone), b'Z' | b'+' | b'-') {
        zone += 1;
        if zone >= end {
            break;
        }
    }
    let (parts, more) = clock(text, start, zone)?;
    if zone == end {
        return if more { None } else { Some((parts, None)) };
    }
    if byte(text, zone) == b'Z' {
        return if byte(text, zone + 1) != 0 { None } else { Some((parts, Some(0))) };
    }
    let sign = if byte(text, zone) == b'-' { -1 } else { 1 };
    let ([hours, minutes, seconds, microseconds], more) = clock(text, zone + 1, end)?;
    if more {
        return None;
    }
    Some((parts, Some(sign * (((hours * 3600 + minutes * 60 + seconds) * 1_000_000) + microseconds))))
}

/// Read a time as CPython's C `datetime.fromisoformat` reads it. Takes its code points. Returns
/// the time, or None when Python raises ValueError for it.
pub fn from_iso_format(points: &[u32]) -> Option<IsoTime> {
    if points.len() < 7 {
        return None;
    }
    let mut points = points.to_vec();
    if let Some(at) = [7, 8, 10].into_iter().take_while(|at| *at <= points.len()).find(|at| points.get(*at).is_some_and(|point| (0xD800..0xE000).contains(point))) {
        points[at] = u32::from('T');
    }
    let text: String = points.iter().map(|point| char::from_u32(*point)).collect::<Option<String>>()?;
    let text = text.as_bytes();
    let separator = separator_at(text);
    let (mut year, mut month, mut day) = date(text, usize::try_from(separator).unwrap_or(usize::MAX))?;
    let mut clock = ([0i64; 4], None);
    let separator = usize::try_from(separator).ok()?;
    if text.len() > separator {
        let lead = byte(text, separator);
        let width = if lead & 0x80 == 0 { 1 } else { match lead & 0xF0 { 0xE0 => 3, 0xF0 => 4, _ => 2 } };
        clock = time(text, separator + width)?;
    }
    let ([mut hour, minute, second, microsecond], offset) = clock;
    if offset.is_some_and(|offset| i128::from(offset).abs() >= MICROSECONDS_PER_DAY) {
        return None;
    }
    if hour == 24 && (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month) {
        if minute != 0 || second != 0 || microsecond != 0 {
            return None;
        }
        hour = 0;
        day += 1;
        if day > days_in_month(year, month) {
            day = 1;
            month += 1;
            if month > 12 {
                month = 1;
                year += 1;
            }
        }
    }
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
        return None;
    }
    let days = days_of(year, month, day)?;
    Some(IsoTime { days, microseconds: ((hour * 60 + minute) * 60 + second) * 1_000_000 + microsecond, offset_microseconds: offset })
}
