//! Reads what a raw commit object records about itself: its parents, its author and its two times.

use saw_utils::local_time::{Now, iso_text};

use super::git_facts::CommitFacts;

/// The earliest commit time read, 0001-01-01T00:00:00Z, in seconds after 1970.
const EARLIEST_SECONDS: i128 = -62_135_596_800;

/// The latest commit time read, 9999-12-31T23:59:59Z, in seconds after 1970.
const LATEST_SECONDS: i128 = 253_402_300_799;

/// What a raw commit object's header records, and which of its lines could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommitRecord {
    pub facts: CommitFacts,
    pub unreadable: Vec<&'static str>,
}

/// Read a raw commit object's header: every parent, and the author and times its lines give.
pub fn commit_record(raw: &[u8]) -> CommitRecord {
    let text = String::from_utf8_lossy(raw);
    let mut record = CommitRecord::default();
    let (mut authored, mut committed) = (false, false);
    for line in text.lines().take_while(|line| !line.is_empty()) {
        if let Some(parent) = line.strip_prefix("parent ") {
            record.facts.parents.push(parent.to_string());
        } else if let Some(signed) = line.strip_prefix("author ") {
            authored = true;
            match signed_by(signed) {
                Some((name, time)) => (record.facts.author, record.facts.author_time) = (name, time),
                None => record.unreadable.push("author line"),
            }
        } else if let Some(signed) = line.strip_prefix("committer ") {
            committed = true;
            match signed_by(signed) {
                Some((_, time)) => record.facts.committer_time = time,
                None => record.unreadable.push("committer line"),
            }
        }
    }
    record.unreadable.extend([(!authored).then_some("author line"), (!committed).then_some("committer line")].into_iter().flatten());
    record
}

/// Read `Name <email> seconds offset` into the name and the time with its offset.
fn signed_by(signed: &str) -> Option<(String, String)> {
    let (name, rest) = signed.rsplit_once('<')?;
    let (_, when) = rest.rsplit_once("> ")?;
    let (seconds, offset) = when.split_once(' ')?;
    let seconds: i128 = seconds.parse().ok().filter(|seconds| (EARLIEST_SECONDS..=LATEST_SECONDS).contains(seconds))?;
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let digits = offset.trim_start_matches(['+', '-']);
    let (hours, minutes) = (digits.get(..2)?.parse::<i64>().ok()?, digits.get(2..4)?.parse::<i64>().ok()?);
    let now = Now { utc_microseconds: seconds * 1_000_000, local_offset_seconds: sign * (hours * 3600 + minutes * 60) };
    Some((name.trim_end().to_string(), iso_text(&now)))
}
