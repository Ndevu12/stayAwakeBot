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
    if carried.carrying.is_empty() {
        return (BTreeMap::new(), Vec::new());
    }
    let reach = Reach { carried, known: RefCell::default() };
    let (mut first_by, mut unknown) = first_arrivals(events, &reach, present);
    let is_tied = |arrival: &UnknownArrival| arrival.reason == UnknownArrivalReason::PushesAtTheSameTime;
    let tied: BTreeSet<String> = unknown.iter().filter(|arrival| is_tied(arrival)).map(|arrival| arrival.blob.clone()).collect();
    let already_unknown: BTreeSet<String> = unknown.iter().filter(|arrival| !is_tied(arrival)).map(|arrival| arrival.blob.clone()).collect();
    for blob in carried.payloads.iter().filter(|blob| !already_unknown.contains(*blob)) {
        let pushed_first = first_by.contains_key(blob) || tied.contains(blob);
        if let Some(arrival) = unexplained(blob, events, carried, &reach, present, pushed_first) {
            first_by.remove(blob);
            unknown.retain(|known| known.blob != *blob);
            unknown.push(arrival);
        }
    }
    (first_by, unknown)
}

/// Give each blob's first push in log order, and the blobs whose first push was partly read, undated,
/// tied in time with another that could have brought them, or started from a commit holding them.
fn first_arrivals(events: &[PushEvent], reach: &Reach<'_>, present: &BTreeSet<String>) -> (BTreeMap<String, usize>, Vec<UnknownArrival>) {
    let mut held_from: BTreeMap<String, usize> = BTreeMap::new();
    for (at, event) in events.iter().enumerate().filter(|(_, event)| present.contains(&event.before)) {
        for blob in reach.of(&event.before) {
            held_from.entry(blob).or_insert(at);
        }
    }
    let held_before = |blob: &str| {
        let at = held_from[blob];
        let reason = if at == 0 { UnknownArrivalReason::BeforeTheLog } else { UnknownArrivalReason::BeforeAPush };
        UnknownArrival { blob: blob.to_string(), reason, by: readable(&events[at]), reference: events[at].reference.clone(), commit: events[at].before.clone(), place: None }
    };
    let (mut first_by, mut unknown) = (BTreeMap::new(), Vec::new());
    let mut placed = BTreeSet::new();
    for (at, event) in events.iter().enumerate().filter(|(_, event)| present.contains(&event.after)) {
        for blob in reach.of(&event.after).difference(&placed).cloned().collect::<Vec<_>>() {
            if held_from.get(&blob).is_some_and(|held| *held <= at) {
                unknown.push(held_before(&blob));
            } else if event.unknown.is_some() {
                unknown.push(UnknownArrival { blob: blob.clone(), reason: UnknownArrivalReason::PushPartlyRead, by: readable(event), reference: event.reference.clone(), commit: event.after.clone(), place: None });
            } else if another_could_be_first(&blob, at, events, reach, present) {
                unknown.push(UnknownArrival { blob: blob.clone(), reason: UnknownArrivalReason::PushesAtTheSameTime, by: readable(event), reference: event.reference.clone(), commit: event.after.clone(), place: None });
            } else {
                first_by.insert(blob.clone(), at);
            }
            placed.insert(blob);
        }
    }
    for blob in held_from.keys().filter(|blob| !placed.contains(*blob)) {
        unknown.push(held_before(blob));
    }
    let undated = events.iter().filter(|event| event.unknown.as_deref() == Some(TIME_UNREADABLE));
    for commit in undated.flat_map(|event| [&event.before, &event.after]).filter(|commit| present.contains(*commit)) {
        for blob in reach.of(commit) {
            if let Some(at) = first_by.remove(&blob) {
                let known = &events[at];
                unknown.push(UnknownArrival { blob, reason: UnknownArrivalReason::PushPartlyRead, by: readable(known), reference: known.reference.clone(), commit: known.after.clone(), place: None });
            }
        }
    }
    (first_by, unknown)
}

/// Tell whether another push the log gives the same time could have brought a blob first: its pushed
/// commit holds the blob and the commit it started from does not.
fn another_could_be_first(blob: &str, at: usize, events: &[PushEvent], reach: &Reach<'_>, present: &BTreeSet<String>) -> bool {
    let Some(time) = utc_microseconds(&events[at].time) else { return false };
    let brings = |event: &PushEvent| present.contains(&event.after) && reach.of(&event.after).contains(blob) && !(present.contains(&event.before) && reach.of(&event.before).contains(blob));
    events.iter().enumerate().any(|(other, event)| other != at && utc_microseconds(&event.time) == Some(time) && brings(event))
}

/// Give a payload's unknown arrival when a ref holds it that the push log does not explain, or when no
/// logged push brought it at all.
fn unexplained(blob: &str, events: &[PushEvent], carried: &Carried<'_>, reach: &Reach<'_>, present: &BTreeSet<String>, first_known: bool) -> Option<UnknownArrival> {
    let reaching: Vec<&PushEvent> = events.iter().filter(|event| present.contains(&event.after) && reach.of(&event.after).contains(blob)).collect();
    let holds = |state: &&RefState| state.kind() != RefKind::Overwritten && (state.tip_blobs.iter().any(|held| held == blob) || (state.history_carries && reach.of(&state.commit).contains(blob)));
    let by = reaching.iter().filter_map(|event| readable(event)).min_by_key(|time| utc_microseconds(time));
    let arrival = |holder: Option<&RefState>| {
        let (reference, commit) = holder.map_or((String::new(), String::new()), |state| (state.reference.clone(), state.commit.clone()));
        UnknownArrival { blob: blob.to_string(), reason: UnknownArrivalReason::OutsideTheLog, by: by.clone(), place: Some(reference.clone()).filter(|place| !place.is_empty()), reference, commit }
    };
    if let Some(holder) = carried.places.iter().filter(holds).find(|state| !explained(state, &reaching, carried)) {
        return Some(arrival(Some(holder)));
    }
    (!first_known).then(|| arrival(None))
}

/// Tell whether the push log explains a ref holding a payload: a push to that branch brought it, or any
/// other ref's tip was built later on a fully read push that held it, an equal tip being one it may predate.
fn explained(state: &RefState, reaching: &[&PushEvent], carried: &Carried<'_>) -> bool {
    if state.kind() == RefKind::Branch {
        return reaching.iter().any(|event| pushed_ref(&event.reference) == state.reference);
    }
    reaching.iter().filter(|event| event.unknown.is_none()).any(|event| event.after != state.commit && carried.facts.brought(&event.after, Some(&state.commit)).is_empty())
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
