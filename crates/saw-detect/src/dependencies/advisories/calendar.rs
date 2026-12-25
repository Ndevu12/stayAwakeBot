//! Counts days on the proleptic Gregorian calendar as Python's `datetime` module counts them.

const ORDINAL_OF_1970_01_01: i64 = 719_163;

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Count the days in a month. Takes the year and a month from 1 to 12. Returns the count.
pub fn days_in_month(year: i64, month: i64) -> i64 {
    [31, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][usize::try_from(month - 1).unwrap_or(0)]
}

/// Count the days from 0001-01-01 to a date, that day being one. Takes the year, a month from 1 to
/// 12 and the day. Returns the ordinal.
fn ordinal(year: i64, month: i64, day: i64) -> i64 {
    let before = year - 1;
    let days_before_month: i64 = (1..month).map(|earlier| days_in_month(year, earlier)).sum();
    before * 365 + before / 4 - before / 100 + before / 400 + days_before_month + day
}

/// Return the date of an ordinal as Python's `ord_to_ymd` does. Takes the ordinal. Returns the
/// year, month and day.
fn date_of(ordinal: i64) -> (i64, i64, i64) {
    let days = ordinal - ORDINAL_OF_1970_01_01 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

/// Return the date a count of days from 1970-01-01 falls on. Takes the days. Returns the year,
/// month and day.
pub fn date_since_epoch(days: i64) -> (i64, i64, i64) {
    date_of(days + ORDINAL_OF_1970_01_01)
}

/// Count the days from 1970-01-01 to a date `datetime` accepts. Takes the year, month and day.
/// Returns the days, or None for a date outside 1..9999 or not on the calendar.
pub fn days_of(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some(ordinal(year, month, day) - ORDINAL_OF_1970_01_01)
}

/// Return the date of an ISO week day, as C's `iso_to_ymd` does. Takes the year, week and day.
/// Returns the year, month and day, which may fall past 9999-12-31, or None for a year, week or
/// day it refuses.
pub fn iso_week_date(year: i64, week: i64, day: i64) -> Option<(i64, i64, i64)> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    let first = ordinal(year, 1, 1);
    let first_weekday = (first + 6) % 7;
    if !(1..53).contains(&week) && !(week == 53 && (first_weekday == 3 || (first_weekday == 2 && is_leap(year)))) {
        return None;
    }
    if !(1..8).contains(&day) {
        return None;
    }
    let week_one_monday = first - first_weekday + if first_weekday > 3 { 7 } else { 0 };
    Some(date_of(week_one_monday + (week - 1) * 7 + (day - 1)))
}
