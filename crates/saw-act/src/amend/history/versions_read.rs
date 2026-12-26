//! Reading the versions a stretch of history adds and keeping the confirmed payloads among them.

use std::collections::BTreeSet;

use saw_detect::extensions::{extension_of, is_source_ext};
use saw_detect::tool_names::READ_BY_TOOLS;
use saw_engine::scan::batches;
use saw_git::history::GitRepo;
use saw_git::pushed::{CommitWithParents, Introduced, MOST_VERSIONS_LISTED, Role, commits_reached, history_entries};
use saw_model::finding::{Confidence, Finding};
use saw_model::fix_report::amend_outcome::{DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::linked_files::stored_files;
use super::stored::stored_entry;
use super::payload_versions::every_copy;
use super::{HistoryPayloads, Reading, Skip, Version, VersionsScanned};

pub const REWRITTEN_VERSIONS: &str = "the versions the rewritten history holds";
pub const PAST_VERSIONS: &str = "the repository's past commits";
pub const PAST_VERSIONS_READ: usize = 5_000;

/// List the commits just before a rewrite: the parents of each planned commit none of whose parents is planned.
pub fn rewrite_boundary(plan: &[CommitWithParents]) -> Vec<String> {
    let inside: BTreeSet<&String> = plan.iter().map(|(sha, _)| sha).collect();
    let outside: BTreeSet<String> =
        plan.iter().filter(|(_, parents)| !parents.iter().any(|parent| inside.contains(parent))).flat_map(|(_, parents)| parents.iter().cloned()).collect();
    outside.into_iter().collect()
}

/// Record the version of a file another step decides about, or that git could not read it.
pub fn note_decided(objects: &GitRepo<'_>, treeish: &str, path: &SurrogateText, decided: &mut BTreeSet<Version>, undecided: &mut BTreeSet<SurrogateText>, unread: &mut Vec<String>) {
    match stored_entry(objects, treeish, path) {
        Err(missed) => {
            undecided.insert(path.clone());
            if !unread.contains(&missed.0) {
                unread.push(missed.0);
            }
        }
        Ok(Some(entry)) => {
            decided.insert((path.clone(), entry.oid));
        }
        Ok(None) => {}
    }
}

/// Read every version the history from a boundary to some tips adds, except those judged before and those `skip` leaves to another step.
/// Gives each confirmed finding with its version.
pub fn confirmed_versions(reading: &Reading<'_>, tips: &[String], boundary: &[String], skip: Skip<'_>, out: &mut HistoryPayloads<'_>, subject: &str, limit: Option<usize>) -> Vec<(Finding, Introduced)> {
    let commits = commits_reached(reading.git, None, reading.repo, tips, boundary);
    let listed = commits.as_ref().and_then(|commits| history_entries(reading.git, None, reading.repo, commits, Role::History, READ_BY_TOOLS, limit.unwrap_or(MOST_VERSIONS_LISTED)));
    let (Some(commits), Some(listed)) = (commits, listed) else {
        out.unread.push(subject.to_string());
        return Vec::new();
    };
    let read: Vec<String> = commits.iter().map(|(commit, _)| commit.clone()).collect();
    out.region.extend(commits);
    out.submodules += listed.submodules;
    if !listed.links_not_held.is_empty() {
        out.unread.push(subject.to_string());
    }
    match limit {
        Some(bound) if !listed.complete => out.cut_at = bound,
        None if !listed.complete => out.unread.push(subject.to_string()),
        _ => {}
    }
    scan_versions(reading, &listed.entries, &read, skip, out)
}

/// Scan the stored versions not judged before for confirmed payloads, and each one not confirmed beside the file one of the commits
/// holds with it, except those `skip` leaves to another step, noting in `out` what was judged, confirmed and not read.
pub fn scan_versions(reading: &Reading<'_>, entries: &[Introduced], commits: &[String], skip: Skip<'_>, out: &mut HistoryPayloads<'_>) -> Vec<(Finding, Introduced)> {
    let mut confirmed = Vec::new();
    let left_alone = left_to_another_step(reading, entries, commits, skip, out);
    let to_judge: Vec<Introduced> = entries.iter().filter(|entry| !left_alone.contains(&version_of(entry)) && !out.confirmed.contains(&version_of(entry)) && !out.judged_before.contains(&version_of(entry))).cloned().collect();
    let fresh: Vec<Introduced> = to_judge.iter().filter(|entry| !out.judged.contains(&version_of(entry))).cloned().collect();
    out.judged.extend(fresh.iter().map(version_of));
    let (beside_another, alone): (Vec<Introduced>, Vec<Introduced>) = fresh.into_iter().partition(|entry| reading.scan.is_judged_beside(&entry.path));
    for batch in batches(&alone).into_iter().chain(batches(&beside_another)) {
        keep_confirmed(&batch, reading.scan.scan(reading.repo, reading.display, &batch), out, &mut confirmed);
    }
    let listed: BTreeSet<SurrogateText> = entries.iter().map(|entry| entry.path.clone()).collect();
    let together = reading.scan.held_together(reading.repo, &to_judge, &listed, commits);
    out.unread.extend(together.unread.iter().map(every_copy));
    for pair in &together.pairs {
        let mut result = reading.scan.scan(reading.repo, reading.display, pair);
        result.unread.retain(|path| !out.unread.contains(&format!("every copy of {path}")));
        result.findings.retain(|(finding, place)| *place == Some(0) && !confirmed.iter().any(|(known, at)| is_known(known, at, finding, &pair[0])));
        keep_confirmed(pair, result, out, &mut confirmed);
    }
    confirmed
}

/// List the versions `skip` leaves to another step at every stored file their name leads to in the commits.
fn left_to_another_step(reading: &Reading<'_>, entries: &[Introduced], commits: &[String], skip: Skip<'_>, out: &mut HistoryPayloads<'_>) -> BTreeSet<Version> {
    let mut left: BTreeSet<Version> = entries.iter().filter(|entry| skip(&entry.path, &entry.oid)).map(version_of).collect();
    let names: BTreeSet<SurrogateText> = left.iter().map(|(name, _)| name.clone()).collect();
    match stored_files(reading.objects, commits.iter(), &names.iter().collect()) {
        None => out.unread.extend(names.iter().map(every_copy)),
        Some(stored) => left.retain(|(name, oid)| stored.get(&(name.clone(), oid.clone())).is_none_or(|files| files.keys().all(|file| skip(file, oid)))),
    }
    left
}

fn version_of(entry: &Introduced) -> Version {
    (entry.path.clone(), entry.oid.clone())
}

fn is_known(known: &Finding, at: &Introduced, finding: &Finding, version: &Introduced) -> bool {
    known.signature_id == finding.signature_id && at.path == version.path && at.oid == version.oid
}

/// Keep the confirmed findings of one scan of some versions, noting what the scan did not read.
fn keep_confirmed(versions: &[Introduced], result: VersionsScanned, out: &mut HistoryPayloads<'_>, confirmed: &mut Vec<(Finding, Introduced)>) {
    out.unread.extend(result.unread.iter().map(|path| format!("every copy of {path}")));
    let mut found_here: BTreeSet<String> = BTreeSet::new();
    for (finding, place) in result.findings {
        if finding.confidence != Confidence::Confirmed || finding.advisory_only {
            continue;
        }
        match place.and_then(|at| versions.get(at)) {
            None => {
                let path = finding.path.with_surrogates_replaced();
                out.unread.push(format!("every copy of {}", if path.is_empty() { "?" } else { &path }));
            }
            Some(entry) => {
                found_here.insert(entry.path.with_surrogates_replaced());
                out.confirmed.insert(version_of(entry));
                confirmed.push((finding, entry.clone()));
            }
        }
    }
    out.partly_read.extend(result.in_part.difference(&found_here).cloned().chain(result.outside_git.iter().cloned()));
    out.runnable.extend(result.runnable.difference(&found_here).cloned());
}

/// Name the past versions read only in part or not at all: one reason for those to review, one for
/// the rest, and one for the submodule versions read past.
pub fn partly_read_reasons(partly: &BTreeSet<String>, runnable: &BTreeSet<String>, found_at: &BTreeSet<String>, submodules: usize) -> Vec<Reason> {
    let to_review: Vec<String> =
        partly.iter().filter(|path| found_at.contains(*path) || is_source_ext(&extension_of(path)) || runnable.contains(*path)).cloned().collect();
    let noted: Vec<String> = partly.iter().filter(|path| !to_review.contains(path)).cloned().collect();
    let mut reasons = Vec::new();
    if submodules > 0 {
        reasons.push(Reason::with(Cause::SubmodulesNotRead, &submodules.to_string(), ""));
    }
    if !to_review.is_empty() {
        reasons.push(Reason::with(Cause::HistoryPartlyRead, &to_review.len().to_string(), &names_that_fit(&to_review, DETAIL_ROOM)));
    }
    if !noted.is_empty() {
        reasons.push(Reason::with(Cause::LargeFilesNotReadInFull, &noted.len().to_string(), &names_that_fit(&noted, DETAIL_ROOM)));
    }
    reasons
}
