//! Works out, for one commit of a rebuild, the repairs, removals and corrections it takes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::Git;
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads};
use crate::write::replacement::baseline::merge_baseline;
use crate::write::replacement::carried_forward::{Carries, Corrections, Repair};

/// For a repaired path, the commits its own check applies in and the narrower check it takes elsewhere.
pub type RepairLimits<'a> = BTreeMap<SurrogateText, (BTreeSet<String>, Carries<'a>)>;

/// A payload version one commit brings in: its path, its blob and the entry its rebuilt parents give it.
pub type Introduced = (SurrogateText, String, Option<Entry>);

/// For a repaired path, the commits that keep its text.
pub type KeptIn = BTreeMap<SurrogateText, BTreeSet<String>>;

/// Give the in-place repairs one commit takes, each with the check that applies in it.
pub fn repairs_at<'a>(commit: &str, clean: &BTreeMap<SurrogateText, Repair<'a>>, clean_in: &RepairLimits<'a>, kept_in: &KeptIn) -> BTreeMap<SurrogateText, Repair<'a>> {
    clean.iter().filter(|(path, _)| !kept_in.get(*path).is_some_and(|commits| commits.contains(commit))).map(|(path, repair)| {
        let carries = match clean_in.get(path) {
            Some((commits, narrower)) if !commits.contains(commit) => *narrower,
            _ => repair.carries,
        };
        (path.clone(), Repair { carries, corrector: repair.corrector })
    }).collect()
}

/// Give the blob to drop at each path in one commit: the one it holds when several are named, else
/// the lowest.
pub fn removals_at(objects: &GitRepo<'_>, commit: &str, remove: &BTreeMap<SurrogateText, String>, remove_in: &BTreeMap<(SurrogateText, String), BTreeSet<String>>) -> BTreeMap<SurrogateText, String> {
    let mut wanted: BTreeMap<SurrogateText, BTreeSet<String>> = remove.iter().map(|(path, oid)| (path.clone(), BTreeSet::from([oid.clone()]))).collect();
    for ((path, oid), commits) in remove_in {
        if commits.contains(commit) {
            wanted.entry(path.clone()).or_default().insert(oid.clone());
        }
    }
    wanted.into_iter().map(|(path, oids)| {
        let held = if oids.len() > 1 { objects.entry_at(commit, &path).flatten().map(|entry| entry.oid) } else { None };
        let chosen = held.filter(|held| oids.contains(held)).unwrap_or_else(|| oids.first().cloned().unwrap_or_default());
        (path, chosen)
    }).collect()
}

/// Merge the corrections a commit's parents carry, dropping a payload blob the parents correct differently.
pub fn inherited(corrections_of: &BTreeMap<String, Corrections>, parents: &[String]) -> Corrections {
    let mut merged = Corrections::new();
    let mut conflicted: BTreeSet<(SurrogateText, String)> = BTreeSet::new();
    for parent in parents {
        for (path, versions) in corrections_of.get(parent).into_iter().flatten() {
            let into = merged.entry(path.clone()).or_default();
            for (blob, entry) in versions {
                let key = (path.clone(), blob.clone());
                if conflicted.contains(&key) {
                    continue;
                }
                if into.get(blob).is_some_and(|held| held != entry) {
                    into.remove(blob);
                    conflicted.insert(key);
                    continue;
                }
                into.insert(blob.clone(), entry.clone());
            }
        }
    }
    merged
}

/// Find the proven payload versions a commit brings in on its own line, each with the version its
/// rebuilt parents give it, or the `(kind, path)` that blocks the commit.
#[allow(clippy::too_many_arguments)]
pub fn introduced(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, parents: &[String], proven: &BTreeMap<SurrogateText, BTreeSet<String>>, corrections: &Corrections, mapping: &BTreeMap<String, String>) -> Result<Vec<Introduced>, (&'static str, SurrogateText)> {
    let objects = GitRepo::new(repo, git, None);
    let mut found = Vec::new();
    let mut baseline = None;
    for (path, blobs) in proven {
        let current = objects.entry_at(commit, path).ok_or(("unreadable", path.clone()))?;
        let Some(current) = current.filter(|current| blobs.contains(&current.oid) && !corrections.get(path).is_some_and(|known| known.contains_key(&current.oid))) else { continue };
        let (tree, conflicted) = baseline.get_or_insert_with(|| {
            let rebuilt: Vec<String> = parents.iter().map(|parent| mapping.get(parent).unwrap_or(parent).clone()).collect();
            merge_baseline(git, scratch, repo, &rebuilt)
        });
        let Some(tree) = tree.as_deref() else { return Err(("shape", path.clone())) };
        if conflicted.contains(path) {
            return Err(("conflicted", path.clone()));
        }
        let entry = objects.entry_at(tree, path).ok_or(("unreadable", path.clone()))?;
        if entry.as_ref().is_some_and(|entry| blobs.contains(&entry.oid)) {
            return Err(("baseline-carries-payload", path.clone()));
        }
        found.push((path.clone(), current.oid, entry));
    }
    Ok(found)
}
