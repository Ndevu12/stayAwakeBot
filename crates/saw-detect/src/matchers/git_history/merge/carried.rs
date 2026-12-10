//! Finds the known payload a merge brought into each path it deviates on.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::matchers::git_history::merge::{HistoryError, Limits, ParentsWrote, PayloadCheck, ReadBudget, Unread, Versions, first_chars};
use crate::matchers::git_history::reads::ObjectReads;
use crate::matchers::git_history::text::decoded_text;
use crate::signatures::Signature;

/// Find the known payload a merge brought into each path it deviates on. Takes the reads, the clean
/// merge's tree, the merge, the paths in order, the merge's parents, the payload check, the limits
/// and the scan's budget. The merge's own versions are always read; only the earlier versions draw
/// on the budget. Returns the payload named per path and the paths that could not be checked, or
/// what git could not list, or why a pattern stopped.
#[allow(clippy::too_many_arguments)]
pub fn carried_payloads(
    reads: &dyn ObjectReads,
    base_tree: &str,
    merge: &str,
    paths: &[String],
    parents: &[String],
    check: &dyn PayloadCheck,
    limits: &Limits,
    budget: &ReadBudget,
) -> Result<(BTreeMap<String, Signature>, Vec<String>), HistoryError> {
    let asked: Vec<SurrogateText> = paths.iter().cloned().map(SurrogateText::Text).collect();
    let Some(held) = reads.entries_at(merge, Some(&asked)) else {
        return Err(Unread(format!("the files of {}", first_chars(merge, 12))).into());
    };
    let held: Vec<(String, _)> = held.into_iter().map(|(path, entry)| (path.with_surrogates_replaced(), entry)).collect();
    let blobs: Vec<(String, String)> = held.iter().filter(|(_, entry)| entry.is_blob()).map(|(path, entry)| (path.clone(), entry.oid.clone())).collect();
    let listed: BTreeSet<&String> = held.iter().map(|(path, _)| path).collect();
    let mut unread: Vec<String> = paths.iter().filter(|path| !listed.contains(path)).cloned().collect();
    let mut seen = BTreeSet::new();
    let oids: Vec<String> = blobs.iter().map(|(_, oid)| oid.clone()).filter(|oid| seen.insert(oid.clone())).collect();
    let read = reads.read_blobs(&oids, limits.largest_blob_bytes, limits.merge_bytes);
    let mut texts: Vec<(String, String)> = Vec::new();
    for (path, oid) in blobs {
        match read.get(&oid) {
            Some(body) => texts.push((path, decoded_text(body))),
            None => unread.push(path),
        }
    }
    let parents_wrote = ParentsWrote::new(reads, parents, limits, budget);
    let mut treeishes: Vec<&str> = Vec::new();
    for treeish in std::iter::once(base_tree).chain(parents.iter().map(String::as_str)) {
        if !treeishes.contains(&treeish) {
            treeishes.push(treeish);
        }
    }
    let read_paths: Vec<String> = texts.iter().map(|(path, _)| path.clone()).collect();
    let earlier: Vec<Versions<'_>> = treeishes.iter().map(|treeish| Versions::new(reads, treeish, read_paths.clone(), limits, budget)).collect();
    let mut payloads = BTreeMap::new();
    for (path, text) in &texts {
        let mut versions_of = || -> Result<Vec<String>, HistoryError> {
            let mut found = Vec::new();
            for versions in &earlier {
                found.extend(versions.of(path)?);
            }
            Ok(found)
        };
        match check.check(path, text, &mut versions_of, &parents_wrote) {
            Ok(Some(signature)) => {
                payloads.insert(path.clone(), signature);
            }
            Ok(None) => {}
            Err(HistoryError::Unread(_)) => unread.push(path.clone()),
            Err(error) => return Err(error),
        }
    }
    Ok((payloads, unread))
}
