//! How `saw fix amend` reads stored versions and committed files: through the engine's own scans,
//! a version batch the engine leaves unscanned read as not read.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_act::amend::history::{CommittedFiles, VersionScan, VersionsScanned};
use saw_act::fix::FolderScan;
use saw_engine::policy::Policy;
use saw_engine::scan::{HeldTogether, LocalRun, ScanSession};
use saw_git::pushed::Introduced;
use saw_model::scan_report::ScanResult;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Scans stored versions with the policy's payload matchers through the engine's session.
pub struct EngineVersions<'a> {
    pub session: &'a ScanSession,
    pub policy: &'a Policy,
}

impl VersionScan for EngineVersions<'_> {
    fn scan(&self, repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let mut scanned = VersionsScanned::default();
        let batches = self.session.payload_versions(self.policy, repo, versions);
        if batches.is_empty() && !versions.is_empty() {
            scanned.unread = versions.iter().map(|version| version.path.with_surrogates_replaced()).collect();
        }
        for batch in batches {
            let place_in_versions = |place: usize| {
                let version = batch.versions.get(place)?;
                versions.iter().position(|given| given.path == version.path && given.oid == version.oid)
            };
            scanned.findings.extend(batch.scan.findings.iter().map(|(finding, place)| (finding.clone(), place.and_then(place_in_versions))));
            scanned.unread.extend(batch.scan.unread);
            scanned.in_part.extend(batch.scan.outside_git);
            scanned.runnable.extend(batch.scan.runnable);
        }
        scanned
    }

    fn read_beside(&self, path: &SurrogateText, listed: &BTreeSet<SurrogateText>) -> BTreeSet<SurrogateText> {
        self.session.read_beside(self.policy, path, listed)
    }

    fn held_together(&self, repo: &Path, versions: &[Introduced], listed: &BTreeSet<SurrogateText>, commits: &[String]) -> HeldTogether {
        self.session.held_together(self.policy, repo, versions, listed, commits)
    }
}

/// Scans the files a commit records through the engine's local run.
pub struct EngineCommittedFiles<'a> {
    pub run: &'a LocalRun<'a>,
}

impl CommittedFiles for EngineCommittedFiles<'_> {
    fn scan_commit(&self, repo: &Path, commit: &str) -> Option<FolderScan> {
        self.run.committed_files(repo, commit).map(as_a_folder_scan)
    }

    fn scan_checkout(&self, repo: &Path, commit: &str, files: Vec<PathBuf>) -> Option<FolderScan> {
        self.run.files_checked_out(repo, commit, files).map(as_a_folder_scan)
    }
}

fn as_a_folder_scan(result: ScanResult) -> FolderScan {
    FolderScan { findings: result.findings, advisories: result.advisories, error: result.error, left_out: result.left_out, ..FolderScan::default() }
}
