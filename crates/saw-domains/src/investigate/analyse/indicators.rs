//! Gives the indicators of compromise: each carried blob, its file's sha256, each carrying commit,
//! each account whose push brought a payload, and each carried file's name.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::{Indicator, IndicatorKind, PushEvent, RepositoryInvestigation};

use super::spread::{full_name, utc_microseconds};

/// Where one indicator was seen and what named it, while the list is gathered.
#[derive(Default)]
struct Seen {
    first_seen: Option<String>,
    /// Whether a repository holds it with no push log time for its arrival.
    undated: bool,
    repositories: BTreeSet<String>,
    signature_ids: BTreeSet<String>,
}

impl Seen {
    fn add(&mut self, repository: &str, signatures: &[String], time: Option<&str>) {
        self.repositories.insert(repository.to_string());
        self.signature_ids.extend(signatures.iter().cloned());
        match time {
            Some(time) if self.first_seen.as_deref().is_none_or(|known| utc_microseconds(time) < utc_microseconds(known)) => self.first_seen = Some(time.to_string()),
            Some(_) => {}
            None => self.undated = true,
        }
    }
}

/// Give every indicator the repositories show, the file sha256 of each blob taken from `sha256_of`.
pub fn indicators(repositories: &[RepositoryInvestigation], sha256_of: &BTreeMap<String, String>) -> Vec<Indicator> {
    let mut seen: BTreeMap<(u8, String), (IndicatorKind, Seen)> = BTreeMap::new();
    let mut add = |kind: IndicatorKind, value: &str, repository: &str, signatures: &[String], time: Option<&str>| {
        seen.entry((kind_rank(kind), value.to_string())).or_insert_with(|| (kind, Seen::default())).1.add(repository, signatures, time);
    };
    for repository in repositories {
        let name = full_name(repository);
        let first_arrival = |blob: &str| earliest(repository.events.iter().filter(|event| event.first_arrival_of.iter().any(|first| first == blob)));
        for payload in &repository.payload_blobs {
            let time = first_arrival(&payload.blob);
            add(IndicatorKind::GitBlob, &payload.blob, &name, &payload.signature_ids, time);
            if let Some(sha256) = sha256_of.get(&payload.blob) {
                add(IndicatorKind::FileSha256, sha256, &name, &payload.signature_ids, time);
            }
            for path in &payload.paths {
                add(IndicatorKind::FileName, path.rsplit('/').next().unwrap_or(path), &name, &payload.signature_ids, time);
            }
        }
        let signatures_of = |blobs: &[String]| -> Vec<String> {
            repository.payload_blobs.iter().filter(|payload| blobs.contains(&payload.blob)).flat_map(|payload| payload.signature_ids.iter().cloned()).collect()
        };
        for carrying in &repository.carrying_commits {
            let time = earliest(repository.events.iter().filter(|event| event.brought_commits.contains(&carrying.commit)));
            add(IndicatorKind::Commit, &carrying.commit, &name, &signatures_of(&carrying.blobs), time);
        }
        for event in repository.events.iter().filter(|event| event.pushed_a_payload()) {
            if let Some(actor) = &event.actor {
                add(IndicatorKind::Actor, actor, &name, &signatures_of(&event.first_arrival_of), earliest(std::iter::once(event)));
            }
        }
    }
    seen.into_iter()
        .map(|((_, value), (kind, seen))| Indicator {
            kind,
            value,
            first_seen: seen.first_seen.filter(|_| !seen.undated),
            repositories: seen.repositories.into_iter().collect(),
            signature_ids: seen.signature_ids.into_iter().collect(),
        })
        .collect()
}

/// Give the earliest of the events' times, None when any of them is not a readable time.
fn earliest<'a>(events: impl Iterator<Item = &'a PushEvent>) -> Option<&'a str> {
    let times: Option<Vec<(i128, &str)>> = events.map(|event| Some((utc_microseconds(&event.time)?, event.time.as_str()))).collect();
    times?.into_iter().min().map(|(_, time)| time)
}

fn kind_rank(kind: IndicatorKind) -> u8 {
    match kind {
        IndicatorKind::FileSha256 => 0,
        IndicatorKind::GitBlob => 1,
        IndicatorKind::Commit => 2,
        IndicatorKind::Actor => 3,
        IndicatorKind::Url => 4,
        IndicatorKind::Domain => 5,
        IndicatorKind::FileName => 6,
    }
}
