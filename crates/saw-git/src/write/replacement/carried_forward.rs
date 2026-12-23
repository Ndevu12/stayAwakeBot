//! Carries corrections already decided for earlier commits into a later commit's recorded tree,
//! with the removal and in-place repair steps a rebuild asks of each commit.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::StillCarries;
use super::corrected_tree::{not_applied, write_corrected};
use crate::calls::{HASH_OBJECT_STORED, REV_PARSE_REVISION};
use crate::governed::{fed, text_of};
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads};
use crate::{Git, Request};

/// The corrections a commit takes: each path mapped from a payload blob to the entry that replaces
/// it, or None where the path is removed.
pub type Corrections = BTreeMap<SurrogateText, BTreeMap<String, Option<Entry>>>;

/// Judges whether a file's content still carries the payload.
pub type Carries<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Rewrites a file's content without the payload.
pub trait Corrector {
    /// Give the content without the payload, none when it cannot be taken out.
    fn correct(&self, content: &[u8]) -> Option<Vec<u8>>;
    /// Tell whether this corrector proves its own rewrite from one content to the other.
    fn proves(&self, _before: &[u8], _after: &[u8]) -> bool {
        false
    }
}

/// An in-place repair of a path: the check that it carries the payload and what takes it out.
#[derive(Clone, Copy)]
pub struct Repair<'a> {
    pub carries: Carries<'a>,
    pub corrector: &'a dyn Corrector,
}

/// The steps besides carried corrections a commit takes: paths whose blob is dropped, paths dropped
/// wherever they still carry the payload, paths whose payload blob gets a set entry, and paths repaired in place.
#[derive(Default, Clone)]
pub struct RemovalSteps<'a> {
    pub remove: BTreeMap<SurrogateText, String>,
    pub purge: BTreeSet<SurrogateText>,
    pub substitute: BTreeMap<SurrogateText, (String, Option<Entry>)>,
    pub clean: BTreeMap<SurrogateText, Repair<'a>>,
}

impl RemovalSteps<'_> {
    /// Tell whether no step is asked.
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.purge.is_empty() && self.substitute.is_empty() && self.clean.is_empty()
    }
}

/// Give `commit`'s tree with the corrections and steps carried into it, `Ok(None)` if the tree did
/// not take the plan, or the `(kind, path)` that could not be made clean.
pub fn carried_forward(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, corrections: &Corrections, still_carries: Option<StillCarries>, steps: &RemovalSteps) -> Result<Option<String>, (&'static str, SurrogateText)> {
    let objects = GitRepo::new(repo, git, None);
    let entry = |path: &SurrogateText| objects.entry_at(commit, path).ok_or_else(|| ("unreadable", path.clone()));
    let carries_here = |path: &SurrogateText| still_carries.is_some_and(|carries| carries(commit, path));
    let mut plan: Vec<(SurrogateText, Option<Entry>)> = Vec::new();
    let mut dropped: BTreeSet<SurrogateText> = BTreeSet::new();
    for (path, oid) in &steps.remove {
        if entry(path)?.is_some_and(|current| current.oid == *oid) {
            plan.push((path.clone(), None));
            dropped.insert(path.clone());
        }
    }
    for path in &steps.purge {
        if !dropped.contains(path) && entry(path)?.is_some() && carries_here(path) {
            plan.push((path.clone(), None));
            dropped.insert(path.clone());
        }
    }
    let substituted = steps.substitute.iter().map(|(path, (blob, set))| (path, BTreeMap::from([(blob.clone(), set.clone())])));
    let carried: Vec<(&SurrogateText, BTreeMap<String, Option<Entry>>)> = corrections.iter().map(|(path, versions)| (path, versions.clone())).chain(substituted).collect();
    let mut settled = dropped.clone();
    for (path, versions) in carried {
        if dropped.contains(path) {
            continue;
        }
        let Some(current) = entry(path)? else { continue };
        match versions.get(&current.oid) {
            Some(set) => {
                plan.push((path.clone(), set.clone()));
                settled.insert(path.clone());
            }
            None if !steps.clean.contains_key(path) && carries_here(path) => return Err(("changed-downstream", path.clone())),
            None => {}
        }
    }
    for (path, repair) in &steps.clean {
        if settled.contains(path) {
            continue;
        }
        let Some(current) = entry(path)? else { continue };
        let original = objects.read_blobs(std::slice::from_ref(&current.oid), u64::MAX, u64::MAX).remove(&current.oid).ok_or_else(|| ("unreadable", path.clone()))?;
        let downstream = || ("changed-downstream", path.clone());
        if !(repair.carries)(&original) {
            if corrections.contains_key(path) && carries_here(path) {
                return Err(downstream());
            }
            continue;
        }
        let cleaned = repair.corrector.correct(&original).filter(|cleaned| !(repair.carries)(cleaned)).ok_or_else(downstream)?;
        if !(is_byte_subsequence(&cleaned, &original) || repair.corrector.proves(&original, &cleaned)) {
            return Err(downstream());
        }
        let written = text_of(git, &fed(repo, HASH_OBJECT_STORED.call(), cleaned));
        if written.is_empty() {
            return Err(downstream());
        }
        plan.push((path.clone(), Some(Entry { mode: current.mode, oid: written })));
    }
    if plan.is_empty() {
        let tree = text_of(git, &Request::new(Some(repo), REV_PARSE_REVISION.with(&[&format!("{commit}^{{tree}}")])));
        return Ok((!tree.is_empty()).then_some(tree));
    }
    let tree = write_corrected(git, scratch, repo, commit, &plan, &"0".repeat(commit.len()));
    Ok(tree.filter(|tree| not_applied(&objects, tree, &plan).is_empty()))
}

/// Tell whether every byte of `part` appears in `whole` in order.
fn is_byte_subsequence(part: &[u8], whole: &[u8]) -> bool {
    let mut rest = whole.iter();
    part.iter().all(|byte| rest.any(|held| held == byte))
}
