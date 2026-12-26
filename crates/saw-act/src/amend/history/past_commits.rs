//! Reading a repository's past commits, on its branches and on every other ref and checkout, and
//! placing each confirmed version a branch holds.

use std::collections::BTreeSet;

use saw_detect::tool_names::READ_BY_TOOLS;
use saw_git::history_tips::branches::listed_branch_refs;
use saw_git::history_tips::history_tips;
use saw_git::own_view::OwnView;
use saw_git::pushed::{Introduced, MOST_VERSIONS_LISTED, tip_versions};
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::beside_another::infected_beside_another;
use super::placement::{Placing, place_history_findings};
use super::stored::stored_entry;
use super::versions_read::{PAST_VERSIONS, PAST_VERSIONS_READ, confirmed_versions, scan_versions};
use super::{HistoryPayloads, Reading, Skip};

/// Read the past commits of every branch, newest first and up to a bound. Gives each confirmed finding with its version.
pub fn past_versions(reading: &Reading<'_>, skip: Skip<'_>, out: &mut HistoryPayloads<'_>) -> Vec<(Finding, Introduced)> {
    let Some(listed) = listed_branch_refs(&OwnView::new(reading.git, None, reading.repo)) else {
        out.unread.push(PAST_VERSIONS.to_string());
        return Vec::new();
    };
    let tips: Vec<String> = listed.into_iter().map(|(_, _, tip)| tip).collect();
    if tips.is_empty() {
        return Vec::new();
    }
    confirmed_versions(reading, &tips, &[], skip, out, PAST_VERSIONS, Some(PAST_VERSIONS_READ))
}

/// Read the past commits, newest first and up to a bound, and place each confirmed version a branch holds.
/// A version the checkout still holds is named for recovery by hand, except one of a file judged beside another.
pub fn read_past_commits<'a>(reading: &Reading<'_>, placing: &Placing<'a>, skip: Skip<'_>, owned_paths: &BTreeSet<SurrogateText>, planned: &BTreeSet<SurrogateText>, out: &mut HistoryPayloads<'a>) {
    let found = past_versions(reading, skip, out);
    read_other_refs(reading, skip, planned, out);
    let mut to_place = Vec::with_capacity(found.len());
    for (finding, entry) in found {
        let held = match stored_entry(reading.objects, "HEAD", &entry.path) {
            Ok(held) => held,
            Err(missed) => {
                out.unread.push(missed.0);
                continue;
            }
        };
        if held.is_some_and(|held| held.oid == entry.oid) && !reading.scan.is_judged_beside(&entry.path) {
            out.manual.push(format!("{} in {}", entry.path.with_surrogates_replaced(), &entry.commit[..entry.commit.len().min(12)]));
            out.named.insert((entry.path.clone(), entry.oid.clone()));
            continue;
        }
        to_place.push((finding, entry));
    }
    place_history_findings(reading, placing, &to_place, skip, owned_paths, out);
}

/// Read what only refs and checkouts other than branches reach, past the versions already read, with the paths another step already repairs.
pub fn read_other_refs(reading: &Reading<'_>, skip: Skip<'_>, planned: &BTreeSet<SurrogateText>, out: &mut HistoryPayloads<'_>) {
    let view = OwnView::new(reading.git, None, reading.repo);
    let listed = listed_branch_refs(&view);
    let (candidates, unsure) = history_tips(&view);
    let Some(listed) = listed else {
        out.unread.push(PAST_VERSIONS.to_string());
        return;
    };
    out.unread.extend(unsure);
    let branch_refs: BTreeSet<&String> = listed.iter().map(|(_, reference, _)| reference).collect();
    let tips: Vec<String> = listed.iter().map(|(_, _, tip)| tip.clone()).collect();
    let others: Vec<String> = candidates.into_iter().map(|(_, tip)| tip).filter(|tip| !branch_refs.contains(tip)).collect::<BTreeSet<_>>().into_iter().collect();
    if others.is_empty() {
        return;
    }
    let Some((commits, held)) = tip_versions(reading.git, None, reading.repo, &others, READ_BY_TOOLS, MOST_VERSIONS_LISTED) else {
        out.unread.push(PAST_VERSIONS.to_string());
        return;
    };
    let judged = out.judged.clone();
    let left_alone = |path: &SurrogateText, oid: &str| skip(path, oid) || judged.contains(&(path.clone(), oid.to_string()));
    let entries: Vec<Introduced> = held.entries.into_iter().filter(|entry| !left_alone(&entry.path, &entry.oid)).collect();
    let cut = !held.complete || entries.len() > PAST_VERSIONS_READ;
    let mut elsewhere = HistoryPayloads { submodules: held.submodules, cut_at: if cut { PAST_VERSIONS_READ } else { 0 }, judged_before: judged.clone(), ..HistoryPayloads::default() };
    let mut found =
        if commits.is_empty() { Vec::new() } else { confirmed_versions(reading, &commits, &tips, skip, &mut elsewhere, PAST_VERSIONS, Some(PAST_VERSIONS_READ)) };
    found.extend(scan_versions(reading, &entries[..entries.len().min(PAST_VERSIONS_READ)], &[], skip, &mut elsewhere));
    out.on_other_refs.extend(found.into_iter().map(|(_, entry)| entry.oid));
    let paths: BTreeSet<SurrogateText> = judged.iter().chain(&elsewhere.judged).map(|(path, _)| path).chain(planned).cloned().collect();
    let commits: Vec<String> = elsewhere.region.keys().cloned().collect();
    out.on_other_refs.extend(infected_beside_another(reading, &paths, &commits, &mut elsewhere.unread));
    out.unread.extend(elsewhere.unread);
    out.partly_read.extend(elsewhere.partly_read);
    out.runnable.extend(elsewhere.runnable);
    out.submodules += elsewhere.submodules;
    if out.cut_at == 0 {
        out.cut_at = elsewhere.cut_at;
    }
}
