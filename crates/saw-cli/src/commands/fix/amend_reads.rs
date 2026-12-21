//! How `saw fix amend` reads stored versions and committed files until the engine reads them: it names
//! every version unread and writes no committed files out, and the amend refuses or asks for review.

use std::path::Path;

use saw_act::amend::history::{CommittedFiles, VersionScan, VersionsScanned};
use saw_act::fix::FolderScan;
use saw_git::pushed::Introduced;

/// A scan of stored versions that reads none of them.
pub struct VersionsNotYetRead;

impl VersionScan for VersionsNotYetRead {
    fn scan(&self, _repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        VersionsScanned { unread: versions.iter().map(|version| version.path.with_surrogates_replaced()).collect(), ..VersionsScanned::default() }
    }
}

/// A scan of a commit's files that never writes them out.
pub struct CommittedFilesNotYetRead;

impl CommittedFiles for CommittedFilesNotYetRead {
    fn scan_commit(&self, _repo: &Path, _commit: &str) -> Option<FolderScan> {
        None
    }
}
