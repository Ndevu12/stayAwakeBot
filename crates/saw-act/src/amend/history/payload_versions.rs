//! The payload versions a run takes out of history, and the other versions merge sweeps remove.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_git::merge::file_text_at;
use saw_utils::encodings::surrogate_text::SurrogateText;

const MOST_COMMITS_WALKED: usize = 100_000;

/// Name every copy of a path, for what git could not read.
pub fn every_copy(path: &SurrogateText) -> String {
    format!("every copy of {}", path.with_surrogates_replaced())
}

/// Collect the blob ids of the payload versions this run takes out of history, and what git could not read.
pub fn payload_blobs(
    objects: &GitRepo<'_>,
    removed: &BTreeMap<SurrogateText, String>,
    substituted: &[String],
    purge_holders: &BTreeMap<SurrogateText, Vec<String>>,
    clean: &BTreeMap<SurrogateText, &dyn Fn(&str) -> bool>,
    clean_commits: &[String],
    merge_payload: (BTreeSet<String>, Vec<String>),
) -> (BTreeSet<String>, Vec<String>) {
    let (mut oids, mut unsure) = merge_payload;
    oids.extend(removed.values().cloned());
    oids.extend(substituted.iter().cloned());
    for (path, holders) in purge_holders {
        for sha in holders {
            match objects.entry_at(sha, path) {
                None => unsure.push(every_copy(path)),
                Some(Some(entry)) => {
                    oids.insert(entry.oid);
                }
                Some(None) => {}
            }
        }
    }
    for (path, carries) in clean {
        for sha in clean_commits {
            match file_text_at(objects, sha, path) {
                None => unsure.push(every_copy(path)),
                Some((oid, text)) if !oid.is_empty() && carries(&text) => {
                    oids.insert(oid);
                }
                Some(_) => {}
            }
        }
    }
    (oids, unsure)
}

/// Find the blob ids of the payload versions of the paths merge sweeps remove, and what git could not walk.
/// An unwalked history counts each swept path's version at its merge.
pub fn merge_payload(
    objects: &GitRepo<'_>,
    swept: &BTreeMap<String, Vec<SurrogateText>>,
    anchored: &BTreeMap<String, Vec<SurrogateText>>,
    survives: &dyn Fn(&str, &SurrogateText) -> bool,
) -> (BTreeSet<String>, Vec<String>) {
    let paths: Vec<SurrogateText> = swept.values().flatten().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let (mut oids, mut unread) = (BTreeSet::new(), Vec::new());
    if paths.is_empty() {
        return (oids, unread);
    }
    let pairs = |by_merge: &BTreeMap<String, Vec<SurrogateText>>| -> Vec<(SurrogateText, String)> {
        by_merge.iter().flat_map(|(merge, listed)| listed.iter().map(move |path| (path.clone(), merge.clone()))).collect()
    };
    let mut at_merge = pairs(anchored);
    let versions = match objects.path_versions(&paths, MOST_COMMITS_WALKED) {
        Ok(found) => found,
        Err(subject) => {
            unread.push(subject);
            None
        }
    };
    match versions {
        None => {
            if unread.is_empty() {
                unread.extend(paths.iter().map(every_copy));
            }
            at_merge = pairs(swept);
        }
        Some(versions) => {
            for (path, by_blob) in &versions {
                oids.extend(by_blob.iter().filter(|(_, writers)| writers.first().is_some_and(|commit| survives(commit, path))).map(|(blob, _)| blob.clone()));
            }
        }
    }
    for (path, merge) in at_merge {
        match objects.entry_at(&merge, &path) {
            None => unread.push(every_copy(&path)),
            Some(Some(entry)) => {
                oids.insert(entry.oid);
            }
            Some(None) => {}
        }
    }
    (oids, unread)
}

/// Find the blob ids of the non-empty versions merge sweeps remove besides the payload, and what git could not read.
pub fn arrived_versions(objects: &GitRepo<'_>, swept: &BTreeMap<String, Vec<SurrogateText>>, payload_oids: &BTreeSet<String>) -> (BTreeSet<String>, Vec<String>) {
    let (mut oids, mut unread) = (BTreeSet::new(), Vec::new());
    for (merge, paths) in swept {
        for path in paths {
            match objects.entry_at(merge, path) {
                None => unread.push(every_copy(path)),
                Some(Some(entry)) if !entry.mode.starts_with("040") && !entry.mode.starts_with("160") && !payload_oids.contains(&entry.oid) => {
                    oids.insert(entry.oid);
                }
                Some(_) => {}
            }
        }
    }
    if !oids.is_empty() {
        let sizes = objects.blob_sizes(&oids.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        oids.retain(|oid| sizes.get(oid).copied().unwrap_or(1) > 0);
    }
    (oids, unread)
}
