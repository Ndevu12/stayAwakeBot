//! The other paths that hold the content of a file taken out or repaired: which are the operator's own, and where any is left.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::reads::ObjectReads;
use saw_git::history_tips::branches::listed_branch_refs;
use saw_git::history_tips::whole_history::holds_its_history;
use saw_git::merge::Unread;
use saw_git::write::rebuild::ordered_graph;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::past::History;
use super::plan_state::{At, Plan};
use crate::amend::history::every_copy;
use crate::amend::plan::foreign_history;
use crate::remediation::oracle::could_not_judge;

/// Split the paths a content was at into the malware's, `found` and any other where saw confirms it, and the others.
pub fn split_by_confirmed(at: &At<'_, '_, '_>, content: &[u8], found: &SurrogateText, paths: Vec<SurrogateText>) -> (Vec<SurrogateText>, Vec<SurrogateText>) {
    let judge = at.run.placing.judge;
    paths.into_iter().partition(|path| path == found || judge.confirms(content, &path.with_surrogates_replaced(), false).is_some_and(|verdict| !could_not_judge(Some(&verdict))))
}

/// Tell whether a content is the operator's own: a branch still has one of `others`, and a commit held it there before any had it as malware.
pub fn was_there_before(at: &At<'_, '_, '_>, oid: &str, malware: &[SurrogateText], others: &[SurrogateText]) -> Result<bool, Unread> {
    if others.is_empty() {
        return Ok(false);
    }
    let tips = branch_tips(at)?;
    if !in_use(at, &tips, others)? {
        return Ok(false);
    }
    let mut since = BTreeSet::new();
    for path in malware {
        since.extend(commits_holding(at, path, oid)?);
    }
    let mut there = BTreeSet::new();
    for path in others {
        there.extend(commits_holding(at, path, oid)?);
    }
    let graph = ordered_graph(at.run.git, at.run.repo, &tips).ok_or_else(|| Unread("the history of this repository".into()))?;
    let whole = holds_its_history(at.view);
    for (commit, parents) in &graph {
        if parents.iter().any(|parent| since.contains(parent)) {
            since.insert(commit.clone());
        } else if parents.is_empty() && !whole && there.contains(commit) {
            since.remove(commit);
        }
    }
    Ok(there.iter().any(|commit| !since.contains(commit)))
}

/// List the commit each branch points at, each once.
fn branch_tips(at: &At<'_, '_, '_>) -> Result<Vec<String>, Unread> {
    let branches = listed_branch_refs(at.view).ok_or_else(|| Unread("the branches of this repository".into()))?;
    Ok(branches.into_iter().map(|(_, _, tip)| tip).collect::<BTreeSet<_>>().into_iter().collect())
}

/// List the commits that brought a content to a path.
fn commits_holding(at: &At<'_, '_, '_>, path: &SurrogateText, oid: &str) -> Result<Vec<String>, Unread> {
    foreign_history(at.plan_repo, path, oid)?.map(|(_, holding)| holding).ok_or_else(|| Unread(every_copy(path)))
}

/// Tell whether every version a path ever had is one content.
pub fn held_nothing_else(at: &At<'_, '_, '_>, path: &SurrogateText, oid: &str) -> Result<bool, Unread> {
    let (holders, holding) = foreign_history(at.plan_repo, path, oid)?.ok_or_else(|| Unread(every_copy(path)))?;
    Ok(holders.len() == holding.len())
}

/// Tell whether any of the commits has a file at one of the paths.
fn in_use(at: &At<'_, '_, '_>, tips: &[String], paths: &[SurrogateText]) -> Result<bool, Unread> {
    for tip in tips {
        if !at.objects.entries_at(tip, Some(paths)).ok_or_else(|| Unread(every_copy(&paths[0])))?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Name the malware's own paths, and a branch that has each, where the branches still hold a content the operator's file shares.
pub fn malware_left(at: &At<'_, '_, '_>, plan: &Plan<'_>, branches: &[(String, String)]) -> Result<Vec<String>, Unread> {
    let shared = plan.shared_contents.keys().collect();
    let left = places_of(at, shared, branches)?.into_iter().filter(|(oid, path, _)| plan.shared_contents.get(oid).is_some_and(|malware| malware.contains(path)));
    Ok(left.map(|(_, _, named)| named).collect())
}

/// Pick the contents of repaired files that the branches still hold only at other paths, at none of which saw confirms them.
pub fn held_elsewhere_only(at: &At<'_, '_, '_>, plan: &Plan<'_>, history: &History<'_>, held: BTreeSet<&String>, branches: &[(String, String)]) -> Result<BTreeSet<String>, Unread> {
    let planned: BTreeSet<SurrogateText> = plan.every_planned_path().into_iter().chain(history.payloads.take_out.keys().map(|(path, _)| path.clone())).collect();
    let files: BTreeSet<&String> = held.into_iter().filter(|oid| at.objects.blob_bytes(oid).is_some()).collect();
    let mut elsewhere: BTreeMap<String, bool> = BTreeMap::new();
    for (oid, path, _) in places_of(at, files, branches)? {
        let content = at.objects.blob_bytes(&oid).ok_or_else(|| Unread(every_copy(&path)))?;
        let malware = planned.contains(&path) || at.run.placing.judge.confirms(&content, &path.with_surrogates_replaced(), false).is_some();
        *elsewhere.entry(oid).or_insert(true) &= !malware;
    }
    Ok(elsewhere.into_iter().filter(|(_, only)| *only).map(|(oid, _)| oid).collect())
}

/// Name each path, and a branch that has it, where the branches still hold the content of a file taken out or repaired.
pub fn copies_left(at: &At<'_, '_, '_>, plan: &Plan<'_>, history: &History<'_>, repaired: &BTreeSet<String>, branches: &[(String, String)]) -> Result<Vec<String>, Unread> {
    let mut taken: BTreeSet<&String> = plan.removals.blobs.values().chain(history.payloads.take_out.keys().map(|(_, oid)| oid)).chain(plan.shared_contents.keys()).chain(repaired).collect();
    if taken.is_empty() {
        return Ok(Vec::new());
    }
    let reached = at.objects.objects_reached(&tips_of(branches), &[]).ok_or_else(|| Unread("every branch".into()))?;
    taken.retain(|oid| reached.contains(*oid));
    let left = places_of(at, taken, branches)?.into_iter().filter(|(_, path, _)| !plan.unhandled.contains(&path.with_surrogates_replaced()));
    Ok(left.map(|(_, _, named)| named).collect::<BTreeSet<_>>().into_iter().collect())
}

/// List each content and path the branches' history has together, and name the path with a branch that still has it.
fn places_of(at: &At<'_, '_, '_>, oids: BTreeSet<&String>, branches: &[(String, String)]) -> Result<Vec<(String, SurrogateText, String)>, Unread> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut on: BTreeMap<(SurrogateText, String), BTreeSet<&String>> = BTreeMap::new();
    for (name, tip) in branches {
        let held = at.objects.entries_at(tip, None).ok_or_else(|| Unread(format!("branch {name}")))?;
        for (path, entry) in held.into_iter().filter(|(_, entry)| oids.contains(&entry.oid)) {
            on.entry((path, entry.oid)).or_default().insert(name);
        }
    }
    let tips = tips_of(branches);
    let mut places = Vec::new();
    for oid in oids {
        for path in paths_reached(at, oid, &tips)? {
            let shown = path.with_surrogates_replaced();
            let names: Vec<&String> = on.remove(&(path.clone(), oid.clone())).unwrap_or_default().into_iter().collect();
            let named = match names.as_slice() {
                [] => format!("{shown} in past commits"),
                [only] => format!("{shown} on {only}"),
                [first, others @ ..] => format!("{shown} on {first} and {} more", others.len()),
            };
            places.push((oid.clone(), path, named));
        }
    }
    Ok(places)
}

/// List the commits the branches point at, each once.
fn tips_of(branches: &[(String, String)]) -> Vec<String> {
    branches.iter().map(|(_, tip)| tip.clone()).collect::<BTreeSet<_>>().into_iter().collect()
}

/// List every path the history the tips reach has a content at.
fn paths_reached(at: &At<'_, '_, '_>, oid: &str, tips: &[String]) -> Result<Vec<SurrogateText>, Unread> {
    at.objects.paths_that_held(oid, tips)?.ok_or_else(|| Unread(format!("the copies of {}", &oid[..oid.len().min(12)])))
}
