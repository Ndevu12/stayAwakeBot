//! A moment as saw reads the clock, and the text main writes for it with
//! `datetime.now(timezone.utc).astimezone().isoformat()`.

const MICROSECONDS_PER_DAY: i128 = 86_400_000_000;

/// A moment: microseconds from 1970-01-01 UTC, and the local offset from UTC there in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    pub utc_microseconds: i128,
    pub local_offset_seconds: i64,
}

/// Write a moment in local time with its offset, as `isoformat` writes it: its microseconds unless
/// there are none, and the offset's seconds unless it has none. Takes the moment. Returns the text.
pub fn iso_text(now: &Now) -> String {
    let local = now.utc_microseconds + i128::from(now.local_offset_seconds) * 1_000_000;
    let (year, month, day) = civil_date(local.div_euclid(MICROSECONDS_PER_DAY) as i64);
    let into_day = local.rem_euclid(MICROSECONDS_PER_DAY) as i64;
    let (seconds, microseconds) = (into_day / 1_000_000, into_day % 1_000_000);
    let fraction = if microseconds == 0 { String::new() } else { format!(".{microseconds:06}") };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{fraction}{}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        offset_text(now.local_offset_seconds)
    )
}

/// Write a local time to the second for a branch name: the date, a dash and the time in digits.
pub fn branch_stamp(now: &Now) -> String {
    iso_text(now).chars().take(19).filter(|part| *part != ':').map(|part| if part == 'T' { '-' } else { part }).collect()
}

/// Write a moment in UTC as `strftime("%Y%m%dT%H%M%SZ")` writes it, its microseconds dropped.
pub fn utc_stamp(utc_microseconds: i128) -> String {
    let (year, month, day) = civil_date(utc_microseconds.div_euclid(MICROSECONDS_PER_DAY) as i64);
    let seconds = utc_microseconds.rem_euclid(MICROSECONDS_PER_DAY) as i64 / 1_000_000;
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

/// Turn float seconds from 1970 into whole microseconds, a half rounded to even.
pub fn microseconds_of_float_seconds(seconds: f64) -> i128 {
    let mut whole = seconds.trunc();
    let mut fraction = half_to_even((seconds - whole) * 1e6);
    if fraction >= 1e6 {
        fraction -= 1e6;
        whole += 1.0;
    } else if fraction < 0.0 {
        fraction += 1e6;
        whole -= 1.0;
    }
    whole as i128 * 1_000_000 + fraction as i128
}

fn half_to_even(value: f64) -> f64 {
    let rounded = value.round();
    if (value - rounded).abs() == 0.5 { 2.0 * (value / 2.0).round() } else { rounded }
}

/// Write an offset from UTC as `isoformat` writes it. Takes the offset in seconds. Returns the text.
fn offset_text(offset_seconds: i64) -> String {
    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let whole = offset_seconds.abs();
    let (hours, minutes, seconds) = (whole / 3600, whole / 60 % 60, whole % 60);
    if seconds == 0 {
        format!("{sign}{hours:02}:{minutes:02}")
    } else {
        format!("{sign}{hours:02}:{minutes:02}:{seconds:02}")
    }
}

/// Name the date some days after 1970-01-01 in the proleptic Gregorian calendar. Takes the days.
/// Returns the year, month and day.
pub(crate) fn civil_date(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 { month_from_march + 3 } else { month_from_march - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
