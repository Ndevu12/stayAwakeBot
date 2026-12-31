//! Reads what a raw commit object records about itself: its parents, its author and its two times.

use saw_utils::local_time::{Now, iso_text};

use super::git_facts::CommitFacts;

/// Read a raw commit object's header, None when it names no author or committer.
pub fn commit_facts(raw: &[u8]) -> Option<CommitFacts> {
    let text = String::from_utf8_lossy(raw);
    let mut facts = CommitFacts::default();
    let (mut authored, mut committed) = (false, false);
    for line in text.lines().take_while(|line| !line.is_empty()) {
        if let Some(parent) = line.strip_prefix("parent ") {
            facts.parents.push(parent.to_string());
        } else if let Some(signed) = line.strip_prefix("author ") {
            let (name, time) = signed_by(signed)?;
            (facts.author, facts.author_time, authored) = (name, time, true);
        } else if let Some(signed) = line.strip_prefix("committer ") {
            (facts.committer_time, committed) = (signed_by(signed)?.1, true);
        }
    }
    (authored && committed).then_some(facts)
}

/// Read `Name <email> seconds offset` into the name and the time with its offset.
fn signed_by(signed: &str) -> Option<(String, String)> {
    let (name, rest) = signed.rsplit_once(" <")?;
    let (_, when) = rest.rsplit_once("> ")?;
    let (seconds, offset) = when.split_once(' ')?;
    let seconds: i128 = seconds.parse().ok()?;
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let digits = offset.trim_start_matches(['+', '-']);
    let (hours, minutes) = (digits.get(..2)?.parse::<i64>().ok()?, digits.get(2..4)?.parse::<i64>().ok()?);
    let now = Now { utc_microseconds: seconds * 1_000_000, local_offset_seconds: sign * (hours * 3600 + minutes * 60) };
    Some((name.to_string(), iso_text(&now)))
}
