//! Gives how the infection spread across repositories: the force-push bursts and the entry.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{Entry, ForcePushBurst, PushEffect, RepositoryInvestigation};

/// The longest a burst lasts from its first force-push, in seconds.
const BURST_WINDOW_SECONDS: i128 = 120;

/// The fewest force-pushes that make a burst.
const BURST_MINIMUM: usize = 3;

/// The effects of a push that brought new content or a new payload.
const BRINGS_NEW: [PushEffect; 3] = [PushEffect::NewPayload, PushEffect::NewContentViaMerge, PushEffect::NewCarrierEditsOnly];

/// Give a logged RFC 3339 time as microseconds after 1970 in UTC, or None.
pub fn utc_microseconds(time: &str) -> Option<i128> {
    saw_utils::rfc3339::utc_microseconds(time)
}

/// Give a repository's full name, its account and its name.
pub fn full_name(repository: &RepositoryInvestigation) -> String {
    format!("{}/{}", repository.account, repository.name)
}

/// Give every run of three or more force-pushes by one account within two minutes of the first.
pub fn bursts(repositories: &[RepositoryInvestigation]) -> Vec<ForcePushBurst> {
    let mut by_actor: BTreeMap<&str, Vec<(i128, &str, String, PushEffect)>> = BTreeMap::new();
    for repository in repositories {
        for event in repository.events.iter().filter(|event| event.kind == "force_push") {
            let (Some(actor), Some(at)) = (event.actor.as_deref(), utc_microseconds(&event.time)) else { continue };
            by_actor.entry(actor).or_default().push((at, &event.time, format!("{}:{}", full_name(repository), event.reference), event.effect));
        }
    }
    let mut found = Vec::new();
    for (actor, mut pushes) in by_actor {
        pushes.sort_by_key(|(at, _, _, _)| *at);
        let mut start = 0;
        while start < pushes.len() {
            let mut end = start;
            while end + 1 < pushes.len() && pushes[end + 1].0 - pushes[start].0 <= BURST_WINDOW_SECONDS * 1_000_000 {
                end += 1;
            }
            if end - start + 1 >= BURST_MINIMUM {
                let targets: BTreeSet<String> = pushes[start..=end].iter().map(|(_, _, target, _)| target.clone()).collect();
                let counted = |effects: &[PushEffect]| pushes[start..=end].iter().filter(|(_, _, _, effect)| effects.contains(effect)).count() as u32;
                found.push(ForcePushBurst {
                    actor: actor.to_string(),
                    start: pushes[start].1.to_string(),
                    count: (end - start + 1) as u32,
                    targets: targets.into_iter().collect(),
                    removed: counted(&[PushEffect::RemovedFromTip]),
                    pushed_again: counted(&[PushEffect::RePushed]),
                    brought_new: counted(&BRINGS_NEW),
                });
                start = end + 1;
            } else {
                start += 1;
            }
        }
    }
    found.sort_by(|one, other| (utc_microseconds(&one.start), &one.actor).cmp(&(utc_microseconds(&other.start), &other.actor)));
    found
}

/// Give the first arrival of infected content: an arrival whose push cannot be named, one with no time
/// first, at the earliest time the log shows infected content, else the earliest push that brought it.
pub fn entry(repositories: &[RepositoryInvestigation]) -> Option<Entry> {
    let known = earliest_known_arrival(repositories);
    let unknowns = repositories.iter().flat_map(|repository| repository.unknown_arrivals.iter().map(move |arrival| (repository, arrival)));
    let Some((repository, arrival)) = unknowns.clone().min_by_key(|(_, arrival)| arrival.by.as_deref().and_then(utc_microseconds).map_or((0, 0), |at| (1, at))) else {
        return known.map(|(_, found)| found);
    };
    let times = unknowns.filter_map(|(_, arrival)| arrival.by.as_deref().and_then(|by| Some((utc_microseconds(by)?, by.to_string()))));
    let earliest_time = times.chain(known.map(|(at, found)| (at, found.time))).min().map(|(_, time)| time);
    let blobs = repository.unknown_arrivals.iter().map(|other| other.blob.clone()).collect();
    Some(Entry {
        account: repository.account.clone(),
        repository: repository.name.clone(),
        time: earliest_time.unwrap_or_default(),
        actor: None,
        reference: arrival.reference.clone(),
        commit: arrival.commit.clone(),
        pushed_as: arrival.commit.clone(),
        blobs,
        how: PushEffect::None,
        unknown: Some(arrival.reason),
    })
}

/// Give the earliest fully read push in any repository that brought new content or a new payload.
fn earliest_known_arrival(repositories: &[RepositoryInvestigation]) -> Option<(i128, Entry)> {
    let mut earliest: Option<(i128, Entry)> = None;
    for repository in repositories {
        for event in &repository.events {
            if event.unknown.is_some() || !BRINGS_NEW.contains(&event.effect) {
                continue;
            }
            let Some(at) = utc_microseconds(&event.time) else { continue };
            if earliest.as_ref().is_some_and(|(known, _)| *known <= at) {
                continue;
            }
            let found = Entry {
                account: repository.account.clone(),
                repository: repository.name.clone(),
                time: event.time.clone(),
                actor: event.actor.clone(),
                reference: event.reference.clone(),
                commit: event.first_carrying_commit.clone().unwrap_or_else(|| event.after.clone()),
                pushed_as: event.after.clone(),
                blobs: event.first_arrival_of.clone(),
                how: event.effect,
                unknown: None,
            };
            earliest = Some((at, found));
        }
    }
    earliest
}
