//! Names the commits that introduced a carried blob: a commit whose diff writes one, and a merge only
//! where the blob is new against every parent.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::documents::investigation::CarryingCommit;

use super::git_facts::{CommitFacts, WrittenAgainstParent};

/// Give each commit that introduced a carried blob, by commit id.
pub fn carrying_commits(diffs: &[WrittenAgainstParent], carried: &BTreeSet<String>, commit: &dyn Fn(&str) -> Option<CommitFacts>) -> BTreeMap<String, CarryingCommit> {
    let mut per_commit: BTreeMap<&str, Vec<BTreeSet<(&str, &str)>>> = BTreeMap::new();
    for diff in diffs {
        let written = diff.written.iter().filter(|(blob, _)| carried.contains(blob)).map(|(blob, path)| (blob.as_str(), path.as_str())).collect();
        per_commit.entry(diff.commit.as_str()).or_default().push(written);
    }
    let mut found = BTreeMap::new();
    for (id, against_parents) in per_commit {
        if against_parents.iter().all(BTreeSet::is_empty) {
            continue;
        }
        let Some(facts) = commit(id) else { continue };
        let Some(new) = new_against_every_parent(&against_parents, facts.parents.len()) else { continue };
        if new.is_empty() {
            continue;
        }
        let blobs: BTreeSet<String> = new.iter().map(|(blob, _)| blob.to_string()).collect();
        let carrying = CarryingCommit {
            commit: id.to_string(),
            author: facts.author,
            author_time: facts.author_time,
            committer_time: facts.committer_time,
            blobs: blobs.into_iter().collect(),
            forged_merge: facts.parents.len() > 1,
        };
        found.insert(id.to_string(), carrying);
    }
    found
}

/// Give what a commit writes new: a merge's writes common to every parent's diff, None when git
/// listed no diff against some parent.
fn new_against_every_parent<'a>(against_parents: &[BTreeSet<(&'a str, &'a str)>], parents: usize) -> Option<BTreeSet<(&'a str, &'a str)>> {
    if parents <= 1 {
        return against_parents.first().cloned();
    }
    if against_parents.len() != parents {
        return None;
    }
    let mut common = against_parents[0].clone();
    for other in &against_parents[1..] {
        common.retain(|written| other.contains(written));
    }
    Some(common)
}
