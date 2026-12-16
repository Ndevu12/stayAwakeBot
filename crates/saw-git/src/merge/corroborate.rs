//! Decides whether a path a merge deviates on is a real evil-merge signal: what git could have done
//! at the path decides what evidence counts.

use crate::history::reads::{GITLINK_MODE, ObjectReads, TREE_MODE};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Name a path git could not read, shown with each byte that is not UTF-8 as U+FFFD.
fn unread(path: &SurrogateText) -> Unread {
    Unread(path.with_surrogates_replaced())
}

use crate::merge::unseen_calls::{calls_neither_side_has, unseen_calls_reason};
use crate::merge::{HistoryError, MergeChecks, Unread};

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

/// Read the file a commit holds at a path. Takes the reads, the commit and the path. Returns its
/// blob id and text, two empty texts when no file is there, or None when git could not read it or a
/// submodule holds the path.
pub fn file_text_at(reads: &dyn ObjectReads, treeish: &str, path: &SurrogateText) -> Option<(String, String)> {
    let entry = reads.entry_at(treeish, path)?;
    match entry {
        None => Some((String::new(), String::new())),
        Some(entry) if entry.mode == TREE_MODE => Some((String::new(), String::new())),
        Some(entry) => reads.blob_text(&entry.oid).map(|text| (entry.oid, text)),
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
/// merge's tree, the merge, the path, the parents, whether the clean merge conflicted there and the
/// checks. Returns the reason when corroborated, None otherwise, or why git could not read what the
/// decision rests on.
pub fn corroborated<P>(
    reads: &dyn ObjectReads,
    base_tree: &str,
    merge: &str,
    path: &SurrogateText,
    parents: &[String],
    conflicted: bool,
    checks: &MergeChecks<'_, P>,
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
    if !conflicted {
        return Ok(Some(CLEAN_DEVIATION.to_string()));
    }
    for (baseline, added) in &pairs {
        let Some((_, before)) = file_text_at(reads, baseline, path) else { return Err(unread(path).into()) };
        if let Some(reason) = (checks.obfuscation)(&path.with_surrogates_replaced(), added, &before)?.filter(|reason| !reason.is_empty()) {
            return Ok(Some(format!("obfuscated merge-introduced hunk: {reason}")));
        }
    }
    let mut sides = Vec::with_capacity(parents.len());
    for parent in parents {
        let Some((_, text)) = file_text_at(reads, parent, path) else { return Err(unread(path).into()) };
        sides.push(text);
    }
    let written: Vec<&str> = pairs.iter().map(|(_, added)| added.as_str()).collect();
    let unseen = calls_neither_side_has(&written.join("\n"), &sides.iter().map(String::as_str).collect::<Vec<_>>());
    Ok((!unseen.is_empty()).then(|| unseen_calls_reason(&unseen)))
}
