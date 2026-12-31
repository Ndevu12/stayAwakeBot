//! Classifies each logged push by what it did to a worm's blobs: the carrying commits it brought, the
//! blobs it was first to bring, the tips before and after, and its effect.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{CarryingCommit, PushEffect, PushEvent, UnknownArrival, UnknownArrivalReason};

use super::git_facts::{GitFacts, NO_COMMIT, TipBlobs};
use super::push_log::LoggedPush;
use super::spread::utc_microseconds;

/// Why a push whose replaced commit git no longer serves is never the basis of attribution.
pub const OVERWRITTEN_UNKNOWN: &str = "overwritten commit not retrievable";

/// Why a push whose pushed commit git no longer serves is unknown.
pub const PUSHED_UNKNOWN: &str = "pushed commit not retrievable";

/// Why a push whose logged time is not an RFC 3339 time is never placed in order.
pub const TIME_UNREADABLE: &str = "logged time not readable";

/// The push kinds whose first arrival may copy an older push the log does not hold.
const BROUGHT_BY_A_MERGE: [&str; 3] = ["branch_creation", "pr_merge", "merge_queue_merge"];

/// What the classification reads besides the log.
pub struct Carried<'a> {
    pub facts: &'a dyn GitFacts,
    pub carrying: &'a BTreeMap<String, CarryingCommit>,
    /// The carried blobs that are a payload and not only a carrier.
    pub payloads: &'a BTreeSet<String>,
    pub tips: &'a TipBlobs<'a>,
    /// Whether the repository stores any carried blob.
    pub any: bool,
}

/// Classify every logged push, oldest first, and give the carried blobs whose arriving push cannot be named.
pub fn classified(log: &[LoggedPush], carried: &Carried<'_>) -> (Vec<PushEvent>, Vec<UnknownArrival>) {
    let mut ordered: Vec<&LoggedPush> = log.iter().collect();
    ordered.sort_by_key(|push| utc_microseconds(&push.timestamp).map_or((1, 0), |at| (0, at)));
    let asked: Vec<String> = ordered.iter().flat_map(|push| [push.before.clone(), push.after.clone()]).flatten().collect();
    let present = if carried.any { carried.facts.existing_commits(&asked) } else { BTreeSet::new() };
    let mut events: Vec<PushEvent> = ordered.into_iter().map(|push| read_push(push, carried, &present)).collect();
    let (first_by, unknown_arrivals) = arrivals(&events, carried, &present);
    for (at, event) in events.iter_mut().enumerate() {
        let firsts: BTreeSet<String> = first_by.iter().filter(|(_, first)| **first == at).map(|(blob, _)| blob.clone()).collect();
        event.new_payload = firsts.iter().any(|blob| carried.payloads.contains(blob));
        event.first_carrying_commit = first_carrying_commit(event, &firsts, carried, &present);
        event.first_arrival_of = firsts.into_iter().collect();
        event.effect = effect_of(event);
    }
    (events, unknown_arrivals)
}

/// Give the push each carried blob first arrived in, and the blobs whose arriving push cannot be named:
/// those the first push holding them could not be fully read for, or held before the push log begins.
fn arrivals(events: &[PushEvent], carried: &Carried<'_>, present: &BTreeSet<String>) -> (BTreeMap<String, usize>, Vec<UnknownArrival>) {
    let reach = Reach { carried, known: std::cell::RefCell::default() };
    let readable = |event: &PushEvent| utc_microseconds(&event.time).is_some().then(|| event.time.clone());
    let log_begins = events.first().and_then(readable);
    let (mut first_by, mut unknown) = (BTreeMap::new(), Vec::new());
    let mut placed = BTreeSet::new();
    for (at, event) in events.iter().enumerate().filter(|(_, event)| present.contains(&event.after)) {
        let new: Vec<String> = reach.of(&event.after).difference(&placed).cloned().collect();
        if new.is_empty() {
            continue;
        }
        let held_before = if event.unknown.is_none() && present.contains(&event.before) { reach.of(&event.before) } else { BTreeSet::new() };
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
            unknown.push(UnknownArrival { blob: blob.clone(), reason, by, reference: event.reference.clone(), commit: commit.clone() });
            placed.insert(blob);
        }
    }
    for event in events.iter().filter(|event| event.unknown.as_deref() == Some(TIME_UNREADABLE) && present.contains(&event.after)) {
        for blob in reach.of(&event.after) {
            if let Some(at) = first_by.remove(&blob) {
                let known = &events[at];
                unknown.push(UnknownArrival { blob, reason: UnknownArrivalReason::PushPartlyRead, by: readable(known), reference: known.reference.clone(), commit: known.after.clone() });
            }
        }
    }
    (first_by, unknown)
}

/// The carried blobs each commit's history holds, asked of git once per commit.
struct Reach<'a> {
    carried: &'a Carried<'a>,
    known: std::cell::RefCell<BTreeMap<String, BTreeSet<String>>>,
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

/// Read one push: the event without its first arrivals.
fn read_push(push: &LoggedPush, carried: &Carried<'_>, present: &BTreeSet<String>) -> PushEvent {
    let commit_or_none = |id: &Option<String>| id.clone().filter(|id| !id.is_empty()).unwrap_or_else(|| NO_COMMIT.to_string());
    let (before, after) = (commit_or_none(&push.before), commit_or_none(&push.after));
    let reference = push.reference.clone().unwrap_or_default();
    let mut event = PushEvent {
        time: push.timestamp.clone(),
        kind: push.activity_type.clone(),
        actor: push.actor_login(),
        reference: reference.strip_prefix("refs/heads/").unwrap_or(&reference).to_string(),
        before: before.clone(),
        after: after.clone(),
        brought_commits: Vec::new(),
        first_arrival_of: Vec::new(),
        first_carrying_commit: None,
        new_payload: false,
        before_tip_carries: None,
        after_tip_carries: None,
        unknown: None,
        effect: PushEffect::None,
    };
    if utc_microseconds(&push.timestamp).is_none() {
        event.unknown = Some(TIME_UNREADABLE.to_string());
    }
    if !carried.any {
        return event;
    }
    let (before_known, after_known) = (before != NO_COMMIT && present.contains(&before), after != NO_COMMIT && present.contains(&after));
    if after_known {
        let new = carried.facts.brought(&after, before_known.then_some(before.as_str()));
        let brought: Vec<&CarryingCommit> = new.iter().filter_map(|commit| carried.carrying.get(commit)).collect();
        event.brought_commits = brought.iter().map(|commit| commit.commit.clone()).collect();
        if before != NO_COMMIT && !before_known && event.unknown.is_none() {
            event.unknown = Some(OVERWRITTEN_UNKNOWN.to_string());
        }
        event.after_tip_carries = Some(!carried.tips.of(&after).is_empty());
    } else if after != NO_COMMIT && event.unknown.is_none() {
        event.unknown = Some(PUSHED_UNKNOWN.to_string());
    }
    if before_known {
        event.before_tip_carries = Some(!carried.tips.of(&before).is_empty());
    }
    event
}

/// Give the earliest commit a push brought that carried one of its first arrivals: the one no other
/// such commit is an ancestor of, the earlier committed first.
fn first_carrying_commit(event: &PushEvent, firsts: &BTreeSet<String>, carried: &Carried<'_>, present: &BTreeSet<String>) -> Option<String> {
    let candidates: Vec<&CarryingCommit> = event.brought_commits.iter().filter_map(|id| carried.carrying.get(id)).filter(|commit| commit.blobs.iter().any(|blob| firsts.contains(blob))).collect();
    if candidates.len() <= 1 {
        return candidates.first().map(|commit| commit.commit.clone());
    }
    let base = Some(event.before.as_str()).filter(|before| present.contains(*before));
    let has_no_earlier = |candidate: &&&CarryingCommit| {
        let ancestors = carried.facts.brought(&candidate.commit, base);
        !candidates.iter().any(|other| other.commit != candidate.commit && ancestors.contains(&other.commit))
    };
    let committed_at = |commit: &CarryingCommit| (utc_microseconds(&commit.committer_time).map_or((1, 0), |at| (0, at)), commit.commit.clone());
    candidates.iter().filter(has_no_earlier).min_by_key(|commit| committed_at(commit)).map(|commit| commit.commit.clone())
}

/// Give a classified push's effect, the rules taken in order.
pub fn effect_of(event: &PushEvent) -> PushEffect {
    let firsts = !event.first_arrival_of.is_empty();
    if event.before_tip_carries == Some(true) && event.after_tip_carries == Some(false) {
        PushEffect::RemovedFromTip
    } else if firsts && BROUGHT_BY_A_MERGE.contains(&event.kind.as_str()) {
        PushEffect::NewContentViaMerge
    } else if event.new_payload {
        PushEffect::NewPayload
    } else if firsts {
        PushEffect::NewCarrierEditsOnly
    } else if !event.brought_commits.is_empty() && event.unknown.is_none() {
        PushEffect::RePushed
    } else if event.kind == "branch_deletion" && event.before_tip_carries == Some(true) {
        PushEffect::DeletedInfectedBranch
    } else {
        PushEffect::None
    }
}
