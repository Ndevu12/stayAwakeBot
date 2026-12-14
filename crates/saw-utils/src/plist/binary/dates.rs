//! Reads the date of a binary property list, seconds from 2001-01-01 held in a float, into the
//! moment `plistlib` gives: rounded to the microsecond as Python's `timedelta` rounds, and refused
//! outside the years `datetime` holds.

use crate::data_value::{Date, DateTime};
use crate::local_time::civil_date;

const MICROSECONDS_PER_SECOND: i128 = 1_000_000;
const MICROSECONDS_PER_DAY: i128 = 86_400 * MICROSECONDS_PER_SECOND;
/// Seconds from 2001 past which no moment falls within the years 1 to 9999.
const FARTHEST_SECONDS: f64 = 1e12;

/// Count the microseconds a float of seconds stands for, as `timedelta(seconds=...)` counts them:
/// the whole seconds exactly, the fraction scaled in float and its leftover rounded half to even.
/// Takes the seconds. Returns the microseconds, or None for seconds that are not finite or too far.
fn microseconds_of(seconds: f64) -> Option<i128> {
    if !seconds.is_finite() || seconds.abs() >= FARTHEST_SECONDS {
        return None;
    }
    let fraction = seconds.fract();
    let mut microseconds = seconds.trunc() as i128 * MICROSECONDS_PER_SECOND;
    if fraction == 0.0 {
        return Some(microseconds);
    }
    let scaled = 1e6 * fraction;
    microseconds += scaled.trunc() as i128;
    let leftover = scaled.fract();
    if leftover != 0.0 {
        let mut rounded = leftover.round();
        if (rounded - leftover).abs() == 0.5 {
            let odd = (microseconds & 1) as f64;
            rounded = 2.0 * ((leftover + odd) * 0.5).round() - odd;
        }
        microseconds += rounded as i128;
    }
    Some(microseconds)
}

/// Read a binary property list's date. Takes its seconds from 2001-01-01. Returns the moment, or
/// None for one Python's `datetime` cannot hold.
pub fn moment_after_2001(seconds: f64) -> Option<DateTime> {
    let day_of = |year, month, day| i128::from(Date { year, month, day }.days_since_epoch()) * MICROSECONDS_PER_DAY;
    let moment = day_of(2001, 1, 1) + microseconds_of(seconds)?;
    if moment < day_of(1, 1, 1) || moment >= day_of(9999, 12, 31) + MICROSECONDS_PER_DAY {
        return None;
    }
    let (year, month, day) = civil_date(moment.div_euclid(MICROSECONDS_PER_DAY) as i64);
    let within_day = moment.rem_euclid(MICROSECONDS_PER_DAY);
    let seconds_of_day = within_day / MICROSECONDS_PER_SECOND;
    Some(DateTime {
        date: Date { year: year as u16, month: month as u8, day: day as u8 },
        hour: (seconds_of_day / 3600) as u8,
        minute: (seconds_of_day / 60 % 60) as u8,
        second: (seconds_of_day % 60) as u8,
        microsecond: (within_day % MICROSECONDS_PER_SECOND) as u32,
        utc_offset_minutes: None,
    })
}
