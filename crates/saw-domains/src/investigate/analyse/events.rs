//! Classifies each logged push by what it did to a worm's blobs: the carrying commits it brought, the
//! blobs it was first to bring, the tips before and after, and its effect.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{CarryingCommit, PushEffect, PushEvent};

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
    pub confirmed: &'a BTreeSet<String>,
    pub tips: &'a TipBlobs<'a>,
    /// Whether the repository stores any carried blob.
    pub any: bool,
}

/// Classify every logged push, oldest first.
pub fn classified(log: &[LoggedPush], carried: &Carried<'_>) -> Vec<PushEvent> {
    let mut ordered: Vec<&LoggedPush> = log.iter().collect();
    ordered.sort_by_key(|push| utc_microseconds(&push.timestamp).map_or((1, 0), |at| (0, at)));
    let asked: Vec<String> = ordered.iter().flat_map(|push| [push.before.clone(), push.after.clone()]).flatten().collect();
    let present = if carried.any { carried.facts.existing_commits(&asked) } else { BTreeSet::new() };
    let mut events = Vec::new();
    let mut brought_blobs = Vec::new();
    for push in ordered {
        let (event, blobs) = read_push(push, carried, &present);
        events.push(event);
        brought_blobs.push(blobs);
    }
    let mut first_by: BTreeMap<&String, usize> = BTreeMap::new();
    for (at, blobs) in brought_blobs.iter().enumerate() {
        if events[at].unknown.is_none() {
            for blob in blobs {
                first_by.entry(blob).or_insert(at);
            }
        }
    }
    for (at, event) in events.iter_mut().enumerate() {
        let firsts: BTreeSet<String> = first_by.iter().filter(|(_, first)| **first == at).map(|(blob, _)| (*blob).clone()).collect();
        event.new_payload = firsts.iter().any(|blob| carried.confirmed.contains(blob));
        event.first_arrival_of = firsts.into_iter().collect();
        event.effect = effect_of(event);
    }
    events
}

/// Read one push: the event without its first arrivals, and the carried blobs its commits brought.
fn read_push(push: &LoggedPush, carried: &Carried<'_>, present: &BTreeSet<String>) -> (PushEvent, BTreeSet<String>) {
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
        new_payload: false,
        before_tip_carries: None,
        after_tip_carries: None,
        unknown: None,
        effect: PushEffect::None,
    };
    let mut blobs = BTreeSet::new();
    if utc_microseconds(&push.timestamp).is_none() {
        event.unknown = Some(TIME_UNREADABLE.to_string());
    }
    if !carried.any {
        return (event, blobs);
    }
    let (before_known, after_known) = (before != NO_COMMIT && present.contains(&before), after != NO_COMMIT && present.contains(&after));
    if after_known {
        let new = carried.facts.brought(&after, before_known.then_some(before.as_str()));
        let brought: Vec<&CarryingCommit> = new.iter().filter_map(|commit| carried.carrying.get(commit)).collect();
        event.brought_commits = brought.iter().map(|commit| commit.commit.clone()).collect();
        blobs = brought.iter().flat_map(|commit| commit.blobs.iter().cloned()).collect();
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
    (event, blobs)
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
    } else if !event.brought_commits.is_empty() {
        PushEffect::RePushed
    } else if event.kind == "branch_deletion" && event.before_tip_carries == Some(true) {
        PushEffect::DeletedInfectedBranch
    } else {
        PushEffect::None
    }
}
