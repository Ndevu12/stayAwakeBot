//! Finds the known payload a merge brought into each path it deviates on.

use std::collections::{BTreeMap, BTreeSet};

use crate::history::reads::ObjectReads;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use crate::merge::{HistoryError, Limits, ParentsWrote, PayloadCheck, ReadBudget, Unread, Versions};
use saw_utils::characters::first_characters;

/// The known payloads a merge brought in, the paths that could not be checked, and what its parents
/// wrote that could not be read to tell whether a payload came from them.
pub struct CarriedPayloads<P> {
    pub payloads: BTreeMap<SurrogateText, P>,
    pub unread: Vec<String>,
    pub parents_unread: Vec<Unread>,
}

/// Find the known payload a merge brought into each path it deviates on, the paths left unchecked and
/// the parents' files left unread, reading earlier versions within the scan's budget.
#[allow(clippy::too_many_arguments)]
pub fn carried_payloads<P>(
    reads: &dyn ObjectReads,
    base_tree: &str,
    merge: &str,
    paths: &[SurrogateText],
    parents: &[String],
    check: &dyn PayloadCheck<Payload = P>,
    limits: &Limits,
    budget: &ReadBudget,
) -> Result<CarriedPayloads<P>, HistoryError> {
    let asked: Vec<SurrogateText> = paths.to_vec();
    let Some(held) = reads.entries_at(merge, Some(&asked)) else {
        return Err(Unread(format!("the files of {}", first_characters(merge, 12))).into());
    };
    let blobs: Vec<(SurrogateText, String)> = held.iter().filter(|(_, entry)| entry.is_blob()).map(|(path, entry)| (path.clone(), entry.oid.clone())).collect();
    let listed: BTreeSet<&SurrogateText> = held.iter().map(|(path, _)| path).collect();
    let mut unread: Vec<String> = paths.iter().filter(|path| !listed.contains(path)).map(SurrogateText::with_surrogates_replaced).collect();
    let mut seen = BTreeSet::new();
    let oids: Vec<String> = blobs.iter().map(|(_, oid)| oid.clone()).filter(|oid| seen.insert(oid.clone())).collect();
    let read = reads.read_blobs(&oids, limits.largest_blob_bytes, limits.merge_bytes);
    let mut texts: Vec<(SurrogateText, String)> = Vec::new();
    for (path, oid) in blobs {
        match read.get(&oid) {
            Some(body) => texts.push((path, decoded_text(body))),
            None => unread.push(path.with_surrogates_replaced()),
        }
    }
    let parents_wrote = ParentsWrote::new(reads, parents, limits, budget);
    let mut treeishes: Vec<&str> = Vec::new();
    for treeish in std::iter::once(base_tree).chain(parents.iter().map(String::as_str)) {
        if !treeishes.contains(&treeish) {
            treeishes.push(treeish);
        }
    }
    let read_paths: Vec<SurrogateText> = texts.iter().map(|(path, _)| path.clone()).collect();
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
        match check.check(&path.with_surrogates_replaced(), text, &mut versions_of, &parents_wrote) {
            Ok(Some(payload)) => {
                payloads.insert(path.clone(), payload);
            }
            Ok(None) => {}
            Err(HistoryError::Unread(_)) => unread.push(path.with_surrogates_replaced()),
            Err(error) => return Err(error),
        }
    }
    let parents_unread = if payloads.is_empty() { Vec::new() } else { parents_wrote.unread() };
    Ok(CarriedPayloads { payloads, unread, parents_unread })
}
