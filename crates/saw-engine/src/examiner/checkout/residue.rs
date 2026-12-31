//! Finds the files a cleanup backed up and then left unchanged.

use std::fs;
use std::path::Path;

use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::ROLLBACK_FOLDER;
use super::entries::{entries_under, posix_text};

const SHOWN: usize = 5;

/// Find the files a cleanup backed up and then left unchanged: a stored original byte-identical to
/// the live file. Takes the folder read. Returns the finding, or None when there are none.
pub(super) fn cleanup_residue(root: &Path) -> Option<Finding> {
    let rollback = root.join(ROLLBACK_FOLDER);
    if !rollback.is_dir() {
        return None;
    }
    let mut entries = entries_under(&rollback, &|_| true);
    entries.sort_by_cached_key(|entry| entry.relative.iter().map(|part| path_text(Path::new(part))).collect::<Vec<SurrogateText>>());
    let unchanged: Vec<SurrogateText> = entries
        .iter()
        .filter(|entry| !entry.is_folder && is_regular_file(&rollback.join(&entry.relative)))
        .filter(|entry| same_bytes(&rollback.join(&entry.relative), &root.join(&entry.relative)))
        .map(|entry| posix_text(&entry.relative))
        .collect();
    let first = unchanged.first()?;
    let stored = unchanged.iter().map(|live| joined([ROLLBACK_FOLDER.into(), live.view()], "/"));
    let also_reads = unchanged.iter().skip(1).cloned().chain(stored).collect();
    let mut shown = unchanged.iter().take(SHOWN).map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>().join(", ");
    if unchanged.len() > SHOWN {
        shown.push_str(" …");
    }
    Some(Finding {
        signature_id: "cleanup-residue".to_string(),
        category: "remediation-residue".to_string(),
        severity: Severity::Low,
        path: first.clone(),
        description: format!(
            "A cleanup backed up {} file(s) here and then left them unchanged: {shown}. Nothing new executes, and this is not what the project would carry.",
            unchanged.len()
        ),
        remediation: Remediation::RerunTheCleanup,
        line: None,
        evidence: None,
        vector: None,
        confidence: Confidence::Residue,
        related_paths: Vec::new(),
        payload_paths: Vec::new(),
        commit_sha: None,
        refs: Vec::new(),
        composed_evidence: true,
        advisory_only: false,
        fix_advice: None,
        fixed_version: None,
        dependency_state: None,
        fix_command: None,
        package: None,
        package_name: None,
        reference: None,
        also_reads,
        went_in: Some(None),
        pre_existing: None, outside_checked_out_history: false,
        matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    })
}

/// Tell whether a path names a regular file and is not a link. Takes the path. Returns the answer.
fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_file())
}

/// Tell whether a stored original and the live file hold the same bytes. Takes both paths. Returns
/// the answer, false when the live path is no file or either cannot be read.
fn same_bytes(original: &Path, live: &Path) -> bool {
    if !fs::metadata(live).is_ok_and(|found| found.is_file()) {
        return false;
    }
    matches!((fs::read(live), fs::read(original)), (Ok(live), Ok(original)) if live == original)
}
