//! Gives the push each carried blob first arrived in, and the blobs whose arriving push cannot be
//! named, a payload among them whenever the push log does not explain a ref that holds it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{PushEvent, RefState, UnknownArrival, UnknownArrivalReason};
use saw_model::documents::investigation_rules::RefKind;

use super::events::{Carried, TIME_UNREADABLE};
use super::spread::utc_microseconds;

/// Give the push each carried blob first arrived in, by its place in `events`, and the blobs whose
/// arriving push cannot be named.
pub fn arrivals(events: &[PushEvent], carried: &Carried<'_>, present: &BTreeSet<String>) -> (BTreeMap<String, usize>, Vec<UnknownArrival>) {
    let reach = Reach { carried, known: RefCell::default() };
    let (mut first_by, mut unknown) = first_arrivals(events, &reach, present);
    let already_unknown: BTreeSet<String> = unknown.iter().map(|arrival| arrival.blob.clone()).collect();
    for blob in carried.payloads.iter().filter(|blob| !already_unknown.contains(*blob)) {
        if let Some(arrival) = unexplained(blob, events, carried, &reach, present, first_by.contains_key(blob)) {
            first_by.remove(blob);
            unknown.push(arrival);
        }
    }
    (first_by, unknown)
}

/// Give each blob's first push in log order, and the blobs whose first push could not be fully read or
/// that were there before the push log begins.
fn first_arrivals(events: &[PushEvent], reach: &Reach<'_>, present: &BTreeSet<String>) -> (BTreeMap<String, usize>, Vec<UnknownArrival>) {
    let log_begins = events.first().and_then(readable);
    let (mut first_by, mut unknown) = (BTreeMap::new(), Vec::new());
    let mut placed = BTreeSet::new();
    for (at, event) in events.iter().enumerate().filter(|(_, event)| present.contains(&event.after)) {
        let new: Vec<String> = reach.of(&event.after).difference(&placed).cloned().collect();
        let held_before = if !new.is_empty() && event.unknown.is_none() && present.contains(&event.before) { reach.of(&event.before) } else { BTreeSet::new() };
        for blob in new {
            let (reason, by, commit) = if event.unknown.is_some() {
                (UnknownArrivalReason::PushPartlyRead, readable(event), &event.after)
            } else if held_before.contains(&blob) {
                (UnknownArrivalReason::BeforeTheLog, log_begins.clone(), &event.before)
            } else {
                first_by.insert(blob.clone(), at);
                placed.insert(blob);
                continue;
            };
            unknown.push(UnknownArrival { blob: blob.clone(), reason, by, reference: event.reference.clone(), commit: commit.clone(), place: None });
            placed.insert(blob);
        }
    }
    for event in events.iter().filter(|event| event.unknown.as_deref() == Some(TIME_UNREADABLE) && present.contains(&event.after)) {
        for blob in reach.of(&event.after) {
            if let Some(at) = first_by.remove(&blob) {
                let known = &events[at];
                unknown.push(UnknownArrival { blob, reason: UnknownArrivalReason::PushPartlyRead, by: readable(known), reference: known.reference.clone(), commit: known.after.clone(), place: None });
            }
        }
    }
    (first_by, unknown)
}

/// Give a payload's unknown arrival when a ref holds it that the push log does not explain, or when no
/// logged push brought it at all.
fn unexplained(blob: &str, events: &[PushEvent], carried: &Carried<'_>, reach: &Reach<'_>, present: &BTreeSet<String>, first_known: bool) -> Option<UnknownArrival> {
    let reaching: Vec<&PushEvent> = events.iter().filter(|event| present.contains(&event.after) && reach.of(&event.after).contains(blob)).collect();
    let holders: Vec<&RefState> = carried.places.iter().filter(|state| state.tip_blobs.iter().any(|held| held == blob) || (state.history_carries && reach.of(&state.commit).contains(blob))).collect();
    let by = reaching.iter().filter_map(|event| readable(event)).min_by_key(|time| utc_microseconds(time));
    let arrival = |reason, holder: Option<&RefState>, by: Option<String>| {
        let (reference, commit) = holder.map_or((String::new(), String::new()), |state| (state.reference.clone(), state.commit.clone()));
        let place = (reason == UnknownArrivalReason::OutsideTheLog).then(|| reference.clone()).filter(|place| !place.is_empty());
        UnknownArrival { blob: blob.to_string(), reason, by, reference, commit, place }
    };
    if let Some(holder) = holders.iter().find(|state| !explained(state, &reaching, carried)) {
        return Some(arrival(UnknownArrivalReason::OutsideTheLog, Some(holder), by));
    }
    match (first_known, holders.first()) {
        (true, _) => None,
        (false, Some(recovered)) => Some(arrival(UnknownArrivalReason::BeforeTheLog, Some(recovered), events.first().and_then(readable))),
        (false, None) => Some(arrival(UnknownArrivalReason::OutsideTheLog, None, by)),
    }
}

/// Tell whether the push log explains a ref holding a payload: a push to that branch or tag brought it,
/// a pull request or other ref was built on a fully read push that held it, or it is an overwritten commit.
fn explained(state: &RefState, reaching: &[&PushEvent], carried: &Carried<'_>) -> bool {
    match state.kind() {
        RefKind::Overwritten => true,
        RefKind::Branch | RefKind::Tag => reaching.iter().any(|event| pushed_ref(&event.reference) == state.reference),
        _ => reaching.iter().filter(|event| event.unknown.is_none()).any(|event| event.after == state.commit || carried.facts.brought(&event.after, Some(&state.commit)).is_empty()),
    }
}

/// Give the full ref name a logged push names.
fn pushed_ref(reference: &str) -> String {
    if reference.starts_with("refs/") { reference.to_string() } else { format!("refs/heads/{reference}") }
}

/// Give a push's time when it is an RFC 3339 time.
fn readable(event: &PushEvent) -> Option<String> {
    utc_microseconds(&event.time).is_some().then(|| event.time.clone())
}

/// The carried blobs each commit's history holds, asked of git once per commit.
struct Reach<'a> {
    carried: &'a Carried<'a>,
    known: RefCell<BTreeMap<String, BTreeSet<String>>>,
}

impl Reach<'_> {
    /// Give the carried blobs the carrying commits in a commit's history introduced.
    fn of(&self, commit: &str) -> BTreeSet<String> {
        if let Some(known) = self.known.borrow().get(commit) {
            return known.clone();
        }
        let history = self.carried.facts.brought(commit, None);
        let held: BTreeSet<String> = history.iter().filter_map(|id| self.carried.carrying.get(id)).flat_map(|carrying| carrying.blobs.iter().cloned()).collect();
        self.known.borrow_mut().insert(commit.to_string(), held.clone());
        held
    }
}
