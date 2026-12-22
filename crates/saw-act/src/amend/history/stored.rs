//! What a stored commit holds at a path, and what a rewrite's rebuilt objects still leave reaching the payload.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::deliveries::is_ancestor;
use saw_git::history::reads::{Entry, ObjectReads};
use saw_git::merge::{Unread, file_text_at};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::oracle::could_not_judge;

/// Asks whether a rebuilt commit still carries a corrected path: true, false, or None when it could not tell.
pub type PathCheck<'c> = &'c dyn Fn(&str, &SurrogateText) -> Option<bool>;

/// List what the rebuilt objects still leave reaching the payload, and what could not be confirmed either way.
pub fn payload_left(
    objects: &GitRepo<'_>,
    olds: &BTreeSet<String>,
    rebuilt: &BTreeSet<String>,
    rewritten: &[(String, String)],
    path_checks: &BTreeMap<SurrogateText, PathCheck<'_>>,
    remove: &BTreeMap<SurrogateText, String>,
) -> (Vec<String>, Vec<String>) {
    let (mut left, mut unsure) = (Vec::new(), Vec::new());
    let mut branches = rewritten.to_vec();
    branches.sort();
    for old in olds {
        for (name, tip) in &branches {
            match is_ancestor(objects, old, tip) {
                None => unsure.push(format!("the rewritten branch {name}")),
                Some(true) => left.push(format!("{} is still reachable from the rebuilt history", short(old))),
                Some(false) => {}
            }
        }
    }
    for sha in rebuilt {
        for (path, check) in path_checks {
            match check(sha, path) {
                None => unsure.push(format!("the rewritten {}", path.with_surrogates_replaced())),
                Some(true) => left.push(format!("{} still carries {}", short(sha), path.with_surrogates_replaced())),
                Some(false) => {}
            }
        }
        for (path, oid) in remove {
            match holds(objects, sha, path, oid) {
                None => unsure.push(format!("the rewritten {}", path.with_surrogates_replaced())),
                Some(true) => left.push(format!("{} still holds {}", short(sha), path.with_surrogates_replaced())),
                Some(false) => {}
            }
        }
    }
    (left, unsure)
}

/// Read the oracle's answer as carries, clean, or None for a version it could not judge.
pub fn judged(verdict: Option<&str>) -> Option<bool> {
    (!could_not_judge(verdict)).then_some(verdict.is_some())
}

fn unread(path: &SurrogateText) -> Unread {
    Unread(format!("every copy of {}", path.with_surrogates_replaced()))
}

/// The entry a commit stores at a path, None when nothing is there, or every copy of the path named unread.
pub fn stored_entry(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText) -> Result<Option<Entry>, Unread> {
    objects.entry_at(treeish, path).ok_or_else(|| unread(path))
}

/// The text of the file a commit stores at a path, empty when no file is there, or every copy of the path named unread.
pub fn stored_text(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText) -> Result<String, Unread> {
    file_text_at(objects, treeish, path).map(|(_, text)| text).ok_or_else(|| unread(path))
}

/// Run one path's step, naming in `unread` once what git could not read.
pub fn naming_unread<T>(unread: &mut Vec<String>, step: impl FnOnce() -> Result<T, Unread>) -> Option<T> {
    match step() {
        Ok(done) => Some(done),
        Err(Unread(subject)) => {
            if !unread.contains(&subject) {
                unread.push(subject);
            }
            None
        }
    }
}

/// Whether the stored version of a file carries a footprint: false when no file is there, None when git could not read it.
pub fn carries_in(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText, carries: &dyn Fn(&str) -> bool) -> Option<bool> {
    let (oid, text) = file_text_at(objects, treeish, path)?;
    Some(!oid.is_empty() && carries(&text))
}

/// Whether a commit holds exactly one blob at a path, None when git could not read the tree.
pub fn holds(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText, oid: &str) -> Option<bool> {
    Some(objects.entry_at(treeish, path)?.is_some_and(|entry| entry.oid == oid))
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
