//! Tells whether a logged commit a repository's copy does not hold could have come in before a push
//! that brought a blob first.

use std::collections::BTreeSet;

use saw_model::documents::investigation::PushEvent;

use super::spread::utc_microseconds;

/// Tell whether any missing commit could have come in before a push that brought a blob first, the
/// push log being complete from its start.
pub fn could_come_before_a_first_push(missing: &BTreeSet<String>, events: &[PushEvent]) -> bool {
    let mut firsts = events.iter().enumerate().filter(|(_, event)| !event.first_arrival_of.is_empty());
    firsts.any(|(first, _)| missing.iter().any(|commit| could_come_before(commit, first, events)))
}

/// Tell whether a missing commit could have come in before the push at `first`, by each push that
/// names it.
fn could_come_before(commit: &str, first: usize, events: &[PushEvent]) -> bool {
    let naming: Vec<usize> = (0..events.len()).filter(|at| events[*at].after == commit || events[*at].before == commit).collect();
    naming.is_empty() || naming.into_iter().any(|at| match came_in_with_or_after(commit, at, events) {
        Some(bound) => bound != first && !later(&events[bound], &events[first]),
        None => true,
    })
}

/// Give the push a missing commit came in with or after: the push that pushed it, else the previous
/// push to the ref it was overwritten on, or none when no dated push bounds it.
fn came_in_with_or_after(commit: &str, at: usize, events: &[PushEvent]) -> Option<usize> {
    if events[at].after == commit {
        return Some(at);
    }
    utc_microseconds(&events[at].time)?;
    events[..at].iter().rposition(|event| event.reference == events[at].reference)
}

/// Tell whether one push's time is readable and later than another's readable time.
fn later(one: &PushEvent, other: &PushEvent) -> bool {
    matches!((utc_microseconds(&one.time), utc_microseconds(&other.time)), (Some(one), Some(other)) if one > other)
}
