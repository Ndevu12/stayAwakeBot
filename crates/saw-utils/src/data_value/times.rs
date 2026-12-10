//! Dates and times read from YAML timestamps, written as Python's `datetime` writes them.

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

/// A date and time, with its offset from UTC in minutes when it names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    pub date: Date,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub microsecond: u32,
    pub utc_offset_minutes: Option<i32>,
}

impl Date {
    /// Write the date as Python's `str` writes it. Returns the text.
    pub fn display_text(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Write the date as Python's `repr` writes it. Returns the text.
    pub fn repr_text(&self) -> String {
        format!("datetime.date({}, {}, {})", self.year, self.month, self.day)
    }

    /// Count the days from 1970-01-01. Returns the count.
    pub fn days_since_epoch(&self) -> i64 {
        let (month, day) = (i64::from(self.month), i64::from(self.day));
        let year = i64::from(self.year) - i64::from(month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146097 + day_of_era - 719468
    }
}

impl DateTime {
    /// Write the date and time as Python's `str` writes them. Returns the text.
    pub fn display_text(&self) -> String {
        let mut written = format!("{} {:02}:{:02}:{:02}", self.date.display_text(), self.hour, self.minute, self.second);
        if self.microsecond != 0 {
            written.push_str(&format!(".{:06}", self.microsecond));
        }
        if let Some(offset) = self.utc_offset_minutes {
            let sign = if offset < 0 { '-' } else { '+' };
            written.push_str(&format!("{sign}{:02}:{:02}", offset.abs() / 60, offset.abs() % 60));
        }
        written
    }

    /// Write the date and time as Python's `repr` writes them. Returns the text.
    pub fn repr_text(&self) -> String {
        let date = self.date;
        let mut written = format!("datetime.datetime({}, {}, {}, {}, {}", date.year, date.month, date.day, self.hour, self.minute);
        if self.microsecond != 0 {
            written.push_str(&format!(", {}, {}", self.second, self.microsecond));
        } else if self.second != 0 {
            written.push_str(&format!(", {}", self.second));
        }
        match self.utc_offset_minutes {
            None => {}
            Some(0) => written.push_str(", tzinfo=datetime.timezone.utc"),
            Some(offset) => written.push_str(&format!(", tzinfo=datetime.timezone({})", timedelta_repr(i64::from(offset) * 60))),
        }
        written.push(')');
        written
    }

    /// Count the microseconds from 1970-01-01 UTC. Returns the count, or None for a time that
    /// names no offset.
    pub fn utc_microseconds(&self) -> Option<i128> {
        let offset = self.utc_offset_minutes?;
        let seconds = i128::from(self.date.days_since_epoch()) * 86400 + i128::from(self.hour) * 3600 + i128::from(self.minute) * 60
            + i128::from(self.second)
            - i128::from(offset) * 60;
        Some(seconds * 1_000_000 + i128::from(self.microsecond))
    }
}

/// A time of day without a date or an offset, as TOML writes a local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Time {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub microsecond: u32,
}

impl Time {
    /// Write the time as Python's `str` writes it. Returns the text.
    pub fn display_text(&self) -> String {
        let written = format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second);
        if self.microsecond == 0 { written } else { format!("{written}.{:06}", self.microsecond) }
    }

    /// Write the time as Python's `repr` writes it. Returns the text.
    pub fn repr_text(&self) -> String {
        let mut written = format!("datetime.time({}, {}", self.hour, self.minute);
        if self.microsecond != 0 {
            written.push_str(&format!(", {}, {}", self.second, self.microsecond));
        } else if self.second != 0 {
            written.push_str(&format!(", {}", self.second));
        }
        written.push(')');
        written
    }
}

/// Write a span of whole seconds as Python's `repr` writes a `timedelta`. Takes the seconds.
/// Returns the text.
pub fn timedelta_repr(seconds: i64) -> String {
    let (days, rest) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    let parts: Vec<String> = [("days", days), ("seconds", rest)].iter().filter(|(_, count)| *count != 0).map(|(name, count)| format!("{name}={count}")).collect();
    format!("datetime.timedelta({})", if parts.is_empty() { "0".to_string() } else { parts.join(", ") })
}
