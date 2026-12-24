//! Scans copies of a repository's files: the named files of each folder of copies, joined into one result.

use std::collections::BTreeSet;
use std::path::Path;

use saw_git::governed::written::{BlobCopies, native};
use saw_model::finding::Finding;
use saw_model::scan_report::ScanResult;
use saw_platform::deadline::finished_before_deadline;
use saw_platform::files::path_text;

use super::run::unscanned;
use super::{ScanSession, notes_for};
use crate::judge::unreadable;
use crate::policy::Policy;

/// Scan each folder of copies and join the results, errored when a file could not be copied. None when the deadline passed.
pub fn scan_copies(session: &ScanSession, policy: &Policy, copies: &BlobCopies) -> Option<ScanResult> {
    let mut result: Option<ScanResult> = None;
    for (folder, names) in &copies.folders {
        let found = named_files(session, policy, folder, names)?;
        result = Some(match result {
            None => found,
            Some(earlier) => joined(earlier, found),
        });
    }
    let mut result = match result {
        Some(result) => result,
        None => ScanResult { error: None, ..unscanned(path_text(&session.scratch().new_dir("the files copied out of git", None).ok()?), String::new()) },
    };
    if !copies.not_copied.is_empty() {
        let names: Vec<String> = copies.not_copied.iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
        result.keep_first_error(Some(&unreadable(&names)));
    }
    Some(result)
}

/// Scan only the named files of a folder.
fn named_files(session: &ScanSession, policy: &Policy, folder: &Path, names: &[Vec<u8>]) -> Option<ScanResult> {
    let run = session.local_run(policy, false);
    let mut target = run.planned_folder(folder);
    target.include_only = Some(names.iter().filter_map(|name| native(name)).collect());
    let judged = finished_before_deadline(|| run.judged(&target, &path_text(folder)))?;
    let mut result = ScanResult::from(&judged);
    let disclosed = notes_for(&target, &BTreeSet::from([String::new()]));
    result.notes.retain(|note| !disclosed.iter().any(|told| note.as_str() == Some(told.as_str())));
    Some(result)
}

/// Join a second scan of the same files into the first: each finding, advisory, note and error of
/// both once, findings compared without when they went in.
pub fn joined(mut first: ScanResult, second: ScanResult) -> ScanResult {
    let undated = |finding: &Finding| Finding { went_in: None, ..finding.clone() };
    for (kept, added) in [(&mut first.findings, second.findings), (&mut first.advisories, second.advisories), (&mut first.informational, second.informational)] {
        let seen: Vec<Finding> = kept.iter().map(undated).collect();
        kept.extend(added.into_iter().filter(|item| !seen.contains(&undated(item))));
    }
    for note in second.notes {
        if !first.notes.contains(&note) {
            first.notes.push(note);
        }
    }
    for name in second.left_out {
        if !first.left_out.contains(&name) {
            first.left_out.push(name);
        }
    }
    first.keep_first_error(second.error.as_deref());
    if first.stored_payload.is_none() {
        first.stored_payload = second.stored_payload;
    }
    first
}
