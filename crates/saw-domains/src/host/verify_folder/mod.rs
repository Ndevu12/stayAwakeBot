//! Content-verifies one suspect folder: scans it whole with the engine, its dependency folders and
//! build outputs included, and grades it on confirmed signatures only.

mod survey;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::examiner::examine::examine;
use saw_engine::examiner::folder::Folder;
use saw_engine::examiner::local::{GitAccess, LocalTarget};
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::judge::judge;
use saw_engine::policy::{Policy, ScanOptions};
use saw_git::Pass;
use saw_model::finding::Confidence;
use saw_platform::files::path_text;
use saw_utils::data_value::Value;

pub use survey::{UNREAD_ARCHIVE, UNREAD_DIR, UNREAD_ESCAPING, UNREAD_EXCLUDED, UNREAD_PARTIAL, UNREAD_SPECIAL};

/// The empty allowlist a verification judges under, which suppresses no finding in a suspect folder.
const NO_ALLOWLIST: &[Value] = &[];

/// The most files a folder may hold for its content to be scanned.
pub const DEFAULT_MAX_FILES: usize = 4000;

/// A content scan's own account of one folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderVerdict {
    /// How many files the folder holds.
    pub files: usize,
    /// The confirmed worm markers found.
    pub markers: Vec<String>,
    /// Whether the folder was walked and read whole and nothing was found.
    pub scanned_clean: bool,
    /// Whether the folder was too large to scan.
    pub too_large: bool,
    /// Whether part of the folder could not be read.
    pub partial: bool,
    /// What stopped the scan, when something did.
    pub error: Option<String>,
    /// What went unread, named.
    pub unread: Vec<String>,
}

/// Verifies suspect folders with the run's policy and one set of matchers.
pub struct FolderVerifier<'a> {
    /// The policy the run resolved, whose signatures, the operator's included, judge each folder.
    pub policy: &'a Policy,
    /// Every matcher, built over the policy's signatures.
    pub matchers: &'a MatcherSet,
    /// The git the scan asks. A verification with no pass given runs in a pass of its own.
    pub git: GitAccess<'a>,
    /// The home folder of the account saw runs as.
    pub home: PathBuf,
    /// The most files a folder may hold for its content to be scanned.
    pub max_files: usize,
}

impl FolderVerifier<'_> {
    /// Content-scan one suspect folder into the scan's account of it.
    pub fn verify(&self, folder: &Path) -> FolderVerdict {
        if !fs::metadata(folder).is_ok_and(|found| found.is_dir()) {
            return FolderVerdict { error: Some("not a directory".to_string()), ..FolderVerdict::default() };
        }
        let survey = survey::survey(folder, self.max_files);
        let Some(files) = survey.files else {
            return FolderVerdict { too_large: true, ..FolderVerdict::default() };
        };
        let unread: Vec<String> = survey.unread.iter().map(|unread| unread.to_string()).collect();
        if !survey.scannable {
            return FolderVerdict { files, partial: true, unread, ..FolderVerdict::default() };
        }
        let own_pass = Pass::default();
        let git = GitAccess { pass: Some(self.git.pass.unwrap_or(&own_pass)), ..self.git };
        let options = verify_options();
        let target = LocalTarget::new(Folder::new(folder.to_path_buf(), path_text(folder), None, &options), &options, self.home.clone(), Some(git));
        let signatures = self.policy.signatures();
        let judged = judge(examine(&target, self.matchers, signatures), NO_ALLOWLIST, &signatures.every_signature());
        let markers: BTreeSet<String> =
            judged.findings().iter().filter(|found| found.confidence == Confidence::Confirmed).map(|found| found.signature_id.clone()).collect();
        if !markers.is_empty() {
            return FolderVerdict { files, markers: markers.into_iter().collect(), ..FolderVerdict::default() };
        }
        if survey.unread.contains(&UNREAD_DIR) {
            return FolderVerdict { files, partial: true, unread, error: judged.error(), ..FolderVerdict::default() };
        }
        if let Some(error) = judged.error() {
            return FolderVerdict { files, error: Some(error), ..FolderVerdict::default() };
        }
        if !survey.complete {
            return FolderVerdict { files, partial: true, unread, ..FolderVerdict::default() };
        }
        FolderVerdict { files, scanned_clean: true, ..FolderVerdict::default() }
    }
}

/// Build the options a verification reads with: every folder but `.git`, advisories on.
fn verify_options() -> ScanOptions {
    ScanOptions {
        exclude_dirs: BTreeSet::from([survey::LEFT_OUT.to_string()]),
        exclude_dirs_named: true,
        keep_dirs: BTreeSet::new(),
        max_file_bytes: 2_000_000,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        branches: false,
        dependency_advisories: true,
        external_audit: false,
    }
}
