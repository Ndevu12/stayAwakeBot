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
    let mut by_actor: BTreeMap<&str, Vec<(i128, &str, String, bool)>> = BTreeMap::new();
    for repository in repositories {
        for event in repository.events.iter().filter(|event| event.kind == "force_push") {
            let (Some(actor), Some(at)) = (event.actor.as_deref(), utc_microseconds(&event.time)) else { continue };
            let removal = event.effect == PushEffect::RemovedFromTip;
            by_actor.entry(actor).or_default().push((at, &event.time, format!("{}:{}", full_name(repository), event.reference), removal));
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
                let removals_only = pushes[start..=end].iter().all(|(_, _, _, removal)| *removal);
                found.push(ForcePushBurst { actor: actor.to_string(), start: pushes[start].1.to_string(), count: (end - start + 1) as u32, targets: targets.into_iter().collect(), removals_only });
                start = end + 1;
            } else {
                start += 1;
            }
        }
    }
    found.sort_by(|one, other| (utc_microseconds(&one.start), &one.actor).cmp(&(utc_microseconds(&other.start), &other.actor)));
    found
}

/// Give the earliest push in any repository that brought new content or a new payload and is not unknown.
pub fn entry(repositories: &[RepositoryInvestigation]) -> Option<Entry> {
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
            };
            earliest = Some((at, found));
        }
    }
    earliest.map(|(_, found)| found)
}
