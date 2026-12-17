//! Decides whether a path a merge deviates on is a real evil-merge signal: what git could have done
//! at the path decides what evidence counts.

use crate::history::reads::{GITLINK_MODE, ObjectReads};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Name a path git could not read, shown with each byte that is not UTF-8 as U+FFFD.
fn unread(path: &SurrogateText) -> Unread {
    Unread(path.with_surrogates_replaced())
}

use crate::history::reads::ConflictVersions;
use crate::merge::judged::{JudgedAt, JudgedResolutions};
use crate::merge::written_lines::{ConflictTexts, resolution_reason};
use crate::merge::{HistoryError, MergeChecks, Unread};

/// What git's own merge did at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMerge<'a> {
    /// It merged the path cleanly.
    Clean,
    /// It conflicted there, with these versions.
    Conflicted(&'a ConflictVersions),
    /// No merge was replayed: every path is read as conflicted against the parents' files.
    Unknown,
}

/// Why a path that did not conflict yet differs from the clean merge is flagged.
pub const CLEAN_DEVIATION: &str =
    "recorded content differs from the clean auto-merge at a path that did NOT conflict — git cannot produce this, so it was edited during the merge";

/// How the reason of a path whose introduced hunk matches a loader signature starts.
pub const LOADER_REASON_PREFIX: &str = "merge-introduced hunk matches signature:";

/// Why a path no parent stores is flagged: the merge brought in a whole new file.
pub const ABSENT_FROM_EVERY_PARENT: &str = "introduced file absent from every parent (review-evading)";

/// Tell whether a commit or tree stores content of its own at a path: a file, a link or a folder,
/// not a submodule there or above it. Takes the reads, the commit or tree and the path. Returns the
/// answer, or the path unread when git could not tell.
pub fn stores_path(reads: &dyn ObjectReads, treeish: &str, path: &SurrogateText) -> Result<bool, Unread> {
    let Some(entry) = reads.entry_at(treeish, path) else { return Err(unread(path)) };
    Ok(entry.is_some_and(|entry| entry.mode != GITLINK_MODE))
}

/// Read the file a commit holds at a path: its blob id and text, two empty texts when no file is there (a submodule or a folder holds no file text), None when git could not read it.
pub fn file_text_at(reads: &dyn ObjectReads, treeish: &str, path: &SurrogateText) -> Option<(String, String)> {
    match reads.entry_at(treeish, path)? {
        Some(entry) if entry.is_blob() => reads.blob_text(&entry.oid).map(|text| (entry.oid, text)),
        _ => Some((String::new(), String::new())),
    }
}

/// List the text a merge added to a path against each baseline that stores it: the clean merge's
/// tree, and the first parent when that differs. Takes the reads, the tree, the merge, the path and
/// the parents. Returns the baseline and added text of each whose text is not blank, or the path
/// unread when git could not compare them.
fn introduced(reads: &dyn ObjectReads, base_tree: &str, merge: &str, path: &SurrogateText, parents: &[String]) -> Result<Vec<(String, String)>, Unread> {
    let first_parent = &parents[0];
    let baselines: Vec<&str> = if first_parent == base_tree { vec![base_tree] } else { vec![base_tree, first_parent] };
    let mut pairs = Vec::new();
    for baseline in baselines {
        if !stores_path(reads, baseline, path)? {
            continue;
        }
        let Some(added) = reads.added_text(baseline, merge, path) else { return Err(unread(path)) };
        pairs.push((baseline.to_string(), added));
    }
    Ok(pairs.into_iter().filter(|(_, added)| !added.trim_matches(is_space).is_empty()).collect())
}

/// Decide whether one deviating path is corroborated as review-evading. Takes the reads, the clean
/// merge's tree, the merge, the path, the parents, what the clean merge did there, the checks and
/// where to name a conflict resolution git could not read, which leaves the other checks' answer
/// standing. Returns the reason when corroborated, None otherwise, or why git could not read what
/// the decision rests on.
pub fn corroborated<P>(
    reads: &dyn ObjectReads,
    base_tree: &str,
    merge: &str,
    path: &SurrogateText,
    parents: &[String],
    merged_at_path: PathMerge<'_>,
    checks: &MergeChecks<'_, P>,
    resolutions_unread: &mut Vec<Unread>,
) -> Result<Option<String>, HistoryError> {
    let mut stored_by_a_parent = false;
    for parent in parents {
        if stores_path(reads, parent, path)? {
            stored_by_a_parent = true;
            break;
        }
    }
    if !stored_by_a_parent {
        return Ok(Some(ABSENT_FROM_EVERY_PARENT.to_string()));
    }
    let pairs = introduced(reads, base_tree, merge, path, parents)?;
    if pairs.is_empty() {
        return Ok(None);
    }
    for (_, added) in &pairs {
        if let Some(hit) = (checks.loader)(added)?.filter(|hit| !hit.is_empty()) {
            return Ok(Some(format!("{LOADER_REASON_PREFIX} {hit}")));
        }
    }
    if merged_at_path == PathMerge::Clean {
        return Ok(Some(CLEAN_DEVIATION.to_string()));
    }
    for (baseline, added) in &pairs {
        let Some((_, before)) = file_text_at(reads, baseline, path) else { return Err(unread(path).into()) };
        if let Some(reason) = (checks.obfuscation)(&path.with_surrogates_replaced(), added, &before)?.filter(|reason| !reason.is_empty()) {
            return Ok(Some(format!("obfuscated merge-introduced hunk: {reason}")));
        }
    }
    match written_reason(reads, base_tree, merge, path, parents, merged_at_path, checks.judged) {
        Ok(reason) => Ok(reason),
        Err(missed) => {
            resolutions_unread.push(missed);
            Ok(None)
        }
    }
}

/// Judge the lines a conflicted path's resolution wrote against its conflict's versions, once in each object store, the path unread when git could not read them.
fn written_reason(
    reads: &dyn ObjectReads,
    base_tree: &str,
    merge: &str,
    path: &SurrogateText,
    parents: &[String],
    merged_at_path: PathMerge<'_>,
    judged: Option<&JudgedResolutions>,
) -> Result<Option<String>, Unread> {
    let versions = match merged_at_path {
        PathMerge::Conflicted(versions) => Some(versions.clone()),
        _ => None,
    };
    let at = JudgedAt { merge: merge.to_string(), against: base_tree.to_string(), path: path.clone(), versions };
    if let Some(known) = judged.and_then(|judged| judged.known(&at)) {
        return Ok(known);
    }
    let reason = resolution_written(reads, base_tree, merge, path, parents, merged_at_path)?;
    if let Some(judged) = judged {
        judged.keep(at, reason.clone());
    }
    Ok(reason)
}

/// Read and judge the lines a conflicted path's resolution wrote, the path unread when git could not read them.
fn resolution_written(reads: &dyn ObjectReads, base_tree: &str, merge: &str, path: &SurrogateText, parents: &[String], merged_at_path: PathMerge<'_>) -> Result<Option<String>, Unread> {
    let blob = |oid: &Option<String>| match oid {
        Some(oid) => reads.blob_text(oid).map(Some).ok_or_else(|| unread(path)),
        None => Ok(None),
    };
    let (versions, sides, with_base, whole_file) = match merged_at_path {
        PathMerge::Conflicted(conflict) => {
            let (ours, base, theirs) = (blob(&conflict.ours)?, blob(&conflict.base)?, blob(&conflict.theirs)?);
            let with_base = match (&conflict.ours, &conflict.base, &conflict.theirs) {
                (Some(ours), Some(base), Some(theirs)) => reads.merged_with_base(ours, base, theirs),
                _ => None,
            };
            let whole_file = ours.is_none() || theirs.is_none() || [&ours, &theirs].into_iter().flatten().any(|text| text.contains('\0'));
            let sides: Vec<String> = [&ours, &theirs].into_iter().flatten().cloned().collect();
            (vec![ours, base, theirs].into_iter().flatten().collect::<Vec<String>>(), sides, with_base, whole_file)
        }
        _ => {
            let mut sides = Vec::with_capacity(parents.len());
            for parent in parents {
                let Some((_, text)) = file_text_at(reads, parent, path) else { return Err(unread(path)) };
                sides.push(text);
            }
            (sides.clone(), sides, None, true)
        }
    };
    let Some((_, marked)) = file_text_at(reads, base_tree, path) else { return Err(unread(path)) };
    let Some(hunks) = reads.added_hunks(base_tree, merge, path) else { return Err(unread(path)) };
    let texts = ConflictTexts { marked: &marked, versions: versions.iter().map(String::as_str).collect(), with_base: with_base.as_deref(), whole_file, sides: sides.iter().map(String::as_str).collect() };
    Ok(resolution_reason(&texts, &hunks))
}
