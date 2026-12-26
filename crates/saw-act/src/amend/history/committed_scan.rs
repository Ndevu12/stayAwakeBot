//! A scan of the files HEAD records, written out exactly as stored, and the file findings it adds.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;

use crate::fix::FolderScan;

/// Writes out the files a commit records, and scans that folder.
pub trait CommittedFiles {
    /// The scan of the files `commit` records in the repository at `repo`, exactly as stored, None when they could not be written out.
    fn scan_commit(&self, repo: &Path, commit: &str) -> Option<FolderScan>;

    /// The scan of some files a checkout of `commit` in the repository holds, None when they could not be written out.
    fn scan_checkout(&self, repo: &Path, commit: &str, files: Vec<PathBuf>) -> Option<FolderScan>;
}

/// A scan of the files HEAD records, None when HEAD names no commit or could not be written out.
pub fn committed_scan(objects: &GitRepo<'_>, repo: &Path, files: &dyn CommittedFiles) -> Option<FolderScan> {
    let head = commit_named(objects, "HEAD");
    if head.is_empty() {
        return None;
    }
    files.scan_commit(repo, &head)
}

/// Add to `scan` each file finding `committed` makes that `scan` does not.
pub fn add_file_findings(scan: &mut FolderScan, committed: &FolderScan) {
    let seen: BTreeSet<(String, String)> = scan.findings.iter().map(|finding| (finding.path.with_surrogates_replaced(), finding.signature_id.clone())).collect();
    let added: Vec<_> = committed
        .findings
        .iter()
        .filter(|finding| finding.commit_sha.as_deref().is_none_or(str::is_empty) && !seen.contains(&(finding.path.with_surrogates_replaced(), finding.signature_id.clone())))
        .cloned()
        .collect();
    scan.findings.extend(added);
}
