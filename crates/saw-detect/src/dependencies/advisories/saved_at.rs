//! Writes the moment a database is saved as main's `now_iso` writes it: the local time, with its
//! offset from UTC, in ISO 8601.

use super::calendar::date_since_epoch;
use super::iso_time::Now;

const MICROSECONDS_PER_DAY: i128 = 86_400_000_000;

/// Write now as `datetime.now(timezone.utc).astimezone().isoformat()` writes it. Takes now. Returns
/// the text, its microseconds left out when they are zero, and its offset's seconds when they are not.
pub fn now_iso(now: &Now) -> String {
    let local = now.utc_microseconds + i128::from(now.local_offset_seconds) * 1_000_000;
    let days = i64::try_from(local.div_euclid(MICROSECONDS_PER_DAY)).unwrap_or_default();
    let within_day = local.rem_euclid(MICROSECONDS_PER_DAY);
    let (year, month, day) = date_since_epoch(days);
    let (seconds, microseconds) = (within_day / 1_000_000, within_day % 1_000_000);
    let mut written = format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60);
    if microseconds != 0 {
        written.push_str(&format!(".{microseconds:06}"));
    }
    let offset = now.local_offset_seconds;
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.unsigned_abs();
    written.push_str(&format!("{sign}{:02}:{:02}", offset / 3600, offset / 60 % 60));
    if !offset.is_multiple_of(60) {
        written.push_str(&format!(":{:02}", offset % 60));
    }
    written
}
