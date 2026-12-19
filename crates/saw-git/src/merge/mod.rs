//! What a merge brought in beyond a clean merge of its parents, and which of it is a real evil-merge
//! signal.

mod budget;
mod carried;
mod corroborate;
mod judged;
mod liveness;
mod parents_wrote;
mod written_lines;

use std::collections::{BTreeMap, BTreeSet};

use crate::history::reads::{ConflictVersions, GITLINK_MODE, HistoryReads, ObjectReads, Replay, ReplayError};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;

pub use budget::{Limits, ReadBudget, Versions, read_versions};
pub use carried::carried_payloads;
pub use corroborate::{ABSENT_FROM_EVERY_PARENT, CLEAN_DEVIATION, LOADER_REASON_PREFIX, PathMerge, corroborated, file_text_at, stores_path};
pub use judged::{JudgedAt, JudgedResolutions};
pub use liveness::{Liveness, introduced_liveness};
pub use parents_wrote::{ParentsWrote, Scope, loosely};
pub use written_lines::{ConflictTexts, RESOLUTION_WROTE_PREFIX, resolution_reason};

/// Git could not read something a decision rests on. Holds what, named for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread(pub String);

/// Why reading one merge stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryError {
    /// Git could not read something the merge's reading rests on.
    Unread(Unread),
    /// A pattern does not compile or ran past its step budget.
    Pattern(PatternError),
    /// No repository could be made to replay the merge in, where main raises out of the scan.
    /// Holds why.
    ReplayFailed(String),
}

impl From<Unread> for HistoryError {
    fn from(unread: Unread) -> HistoryError {
        HistoryError::Unread(unread)
    }
}

impl From<PatternError> for HistoryError {
    fn from(error: PatternError) -> HistoryError {
        HistoryError::Pattern(error)
    }
}

/// Cut text to its first characters, as Python's `text[:count]` does. Takes the text and the count.
/// Returns the start.
pub fn first_chars(text: &str, count: usize) -> &str {
    text.char_indices().nth(count).map_or(text, |(at, _)| &text[..at])
}

/// Checks a merge's version of a file for a known payload no earlier version and no parent wrote.
pub trait PayloadCheck {
    /// What the check names a payload by.
    type Payload;

    /// Check one file. Takes its path, the merge's text of it, the reading of its earlier versions
    /// and what the merge's parents wrote. Returns the payload it carries, or None, or why it could
    /// not be checked.
    fn check(
        &self,
        path: &str,
        merged: &str,
        earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>,
        parents: &ParentsWrote<'_>,
    ) -> Result<Option<Self::Payload>, HistoryError>;
}

/// Names the loader signature a hunk matches. Takes the hunk.
pub type LoaderCheck<'a> = dyn Fn(&str) -> Result<Option<String>, PatternError> + 'a;

/// Names the obfuscation in a hunk. Takes the path, the hunk and the file before it.
pub type ObfuscationCheck<'a> = dyn Fn(&str, &str, &str) -> Result<Option<String>, PatternError> + 'a;

/// The checks injected into the reading of a merge, each payload named as `P`.
pub struct MergeChecks<'a, P> {
    /// Names the loader signature a merge-introduced hunk matches. Takes the hunk.
    pub loader: &'a LoaderCheck<'a>,
    /// Names the obfuscation in a hunk. Takes the path, the hunk and the file before it.
    pub obfuscation: &'a ObfuscationCheck<'a>,
    /// The known-payload check, None to check no payload.
    pub payload: Option<&'a dyn PayloadCheck<Payload = P>>,
    /// The limits on what is read.
    pub limits: &'a Limits,
    /// The conflict resolutions already judged in the scanned repository's object store, None to keep none.
    pub judged: Option<&'a JudgedResolutions>,
}

/// What one merge brought in beyond a clean merge of its parents: flagged paths, payloads, paths whose
/// payload or judgement could not be read, and conflict resolutions git could not read.
#[derive(Debug, Clone, PartialEq)]
pub struct MergeEvidence<P> {
    pub flagged: BTreeMap<SurrogateText, String>,
    pub payloads: BTreeMap<SurrogateText, P>,
    pub unread: Vec<String>,
    pub unjudged: Vec<Unread>,
    pub resolutions_unread: Vec<Unread>,
}

impl<P> Default for MergeEvidence<P> {
    fn default() -> Self {
        MergeEvidence { flagged: BTreeMap::new(), payloads: BTreeMap::new(), unread: Vec::new(), unjudged: Vec::new(), resolutions_unread: Vec::new() }
    }
}

/// Read what a merge brought in beyond a clean merge of its parents. Takes the history, the merge,
/// the scan's replay repository (one is made for this merge when None), the checks, the scan's
/// read budget and where to leave the warning main prints when no replay repository can be made.
/// Returns the evidence, or why the merge could not be read.
pub fn merge_evidence<P>(
    history: &dyn HistoryReads,
    merge: &str,
    replay: Option<&dyn Replay>,
    checks: &MergeChecks<'_, P>,
    budget: &ReadBudget,
    unreplayed: &dyn Fn(String),
) -> Result<MergeEvidence<P>, HistoryError> {
    let Some(parents) = history.objects().parents(merge) else {
        return Err(Unread(format!("merge {}", first_chars(merge, 12))).into());
    };
    if parents.len() < 2 {
        return Ok(MergeEvidence::default());
    }
    if parents.len() != 2 {
        return flag(history.objects(), merge, &parents, &parents[0], None, checks, budget);
    }
    let made;
    let replay = match replay {
        Some(replay) => Some(replay),
        None => {
            made = match history.replay() {
                Ok(made) => Some(made),
                Err(ReplayError::Unavailable(warning)) => {
                    unreplayed(warning);
                    None
                }
                Err(ReplayError::Failed(why)) => return Err(HistoryError::ReplayFailed(why)),
            };
            made.as_deref()
        }
    };
    let merged = replay.and_then(|replay| {
        let merged = replay.merge_tree(&parents[0], &parents[1]);
        replay.notices().into_iter().for_each(unreplayed);
        merged.map(|merged| (replay, merged))
    });
    match merged {
        Some((replay, merged)) => flag(replay.objects(), merge, &parents, &merged.tree, Some(&merged.conflicted), checks, budget),
        None => flag(history.objects(), merge, &parents, &parents[0], None, checks, budget),
    }
}

/// The `git diff --diff-filter` letters of every change that leaves content at a path: added, copied, modified, renamed and type changed.
const CONTENT_WRITING_STATUSES: &str = "ACMRT";

/// Drop the paths a merge turned from a file or link into a submodule: a submodule entry holds no file text.
fn without_files_turned_into_submodules(reads: &dyn ObjectReads, base_tree: &str, merge: &str, paths: BTreeSet<SurrogateText>) -> Result<BTreeSet<SurrogateText>, Unread> {
    if paths.is_empty() {
        return Ok(paths);
    }
    let unread = || Unread(format!("what {} changes", first_chars(merge, 12)));
    let asked: Vec<SurrogateText> = paths.iter().cloned().collect();
    let held = reads.entries_at(merge, Some(&asked)).ok_or_else(unread)?;
    let submodules: Vec<SurrogateText> = held.into_iter().filter(|(_, entry)| entry.mode == GITLINK_MODE).map(|(path, _)| path).collect();
    if submodules.is_empty() {
        return Ok(paths);
    }
    let before = reads.entries_at(base_tree, Some(&submodules)).ok_or_else(unread)?;
    let turned: BTreeSet<SurrogateText> = before.into_iter().filter(|(_, entry)| entry.mode != GITLINK_MODE).map(|(path, _)| path).collect();
    Ok(paths.into_iter().filter(|path| !turned.contains(path)).collect())
}

/// Read the corroborated paths a merge changed against a base tree, and the payloads they carry.
/// Takes the repository the base tree is read in, the merge, its parents, the base tree, the paths
/// that conflicted (None when unknown), the checks and the budget. Returns the evidence, or why
/// the merge could not be read.
fn flag<P>(
    reads: &dyn ObjectReads,
    merge: &str,
    parents: &[String],
    base_tree: &str,
    conflicted: Option<&BTreeMap<SurrogateText, ConflictVersions>>,
    checks: &MergeChecks<'_, P>,
    budget: &ReadBudget,
) -> Result<MergeEvidence<P>, HistoryError> {
    let Some(listed) = reads.changed_paths(base_tree, merge, CONTENT_WRITING_STATUSES) else {
        return Err(Unread(format!("what {} changes", first_chars(merge, 12))).into());
    };
    let deviating = without_files_turned_into_submodules(reads, base_tree, merge, listed)?;
    let mut evidence = MergeEvidence::default();
    for path in &deviating {
        let merged_at_path = match conflicted.map(|conflicted| conflicted.get(path)) {
            None => PathMerge::Unknown,
            Some(None) => PathMerge::Clean,
            Some(Some(versions)) => PathMerge::Conflicted(versions),
        };
        match corroborated(reads, base_tree, merge, path, parents, merged_at_path, checks, &mut evidence.resolutions_unread) {
            Ok(Some(reason)) => {
                evidence.flagged.insert(path.clone(), reason);
            }
            Ok(None) => {}
            Err(HistoryError::Unread(missed)) => evidence.unjudged.push(missed),
            Err(error) => return Err(error),
        }
    }
    let Some(payload) = checks.payload.filter(|_| !deviating.is_empty()) else { return Ok(evidence) };
    let sorted: Vec<SurrogateText> = deviating.into_iter().collect();
    match carried_payloads(reads, base_tree, merge, &sorted, parents, payload, checks.limits, budget) {
        Ok((payloads, unread)) => {
            evidence.payloads = payloads;
            evidence.unread = unread;
        }
        Err(HistoryError::Unread(_)) => evidence.unread = sorted.iter().map(SurrogateText::with_surrogates_replaced).collect(),
        Err(error) => return Err(error),
    }
    let unjudged: Vec<&String> = evidence.unjudged.iter().map(|missed| &missed.0).collect();
    evidence.unread.retain(|path| !unjudged.contains(&path));
    Ok(evidence)
}
