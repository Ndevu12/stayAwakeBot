//! Finds the files a worm wave stages on a developer host: downloaded tooling, data bundled for
//! exfiltration, and a known worm's staging kit.

use std::io;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_platform::{host_denial, host_names, sandbox::scratch::temp_folder};

use super::models::HygieneIssue;
use super::outcome::{CheckOutcome, run_probe};
use super::verify_folder::FolderVerdict;

mod findings;
mod grading;
mod locations;
mod probe;
mod staging_kits;

pub use locations::{global_folders, npm_prefix_roots, other_shared_temp_folders, posix_install_prefixes, shared_temp_folder, temp_folders, usable_prefix};

/// What this check needs to know about the host it runs on.
pub struct HostFacts {
    /// The home folder of the account saw runs as.
    pub home: PathBuf,
    /// The environment variables saw runs with.
    pub environment: Environment,
    /// The temporary folder the environment names.
    pub temp_folder: PathBuf,
    /// The machine-wide temporary folder every account shares.
    pub shared_temp_folder: PathBuf,
    /// The other machine-wide temporary folders every account shares.
    pub other_shared_temp_folders: Vec<PathBuf>,
    /// The folders Node is installed under on a host that is not Windows.
    pub posix_install_prefixes: Vec<PathBuf>,
    /// The folder saw runs in.
    pub working_folder: PathBuf,
    /// The host's name, as Python holds it.
    pub host_name: Option<SurrogateText>,
    /// The name of the account saw runs as, as Python holds it.
    pub user_name: Option<SurrogateText>,
    /// Whether the host runs Windows.
    pub windows: bool,
}

impl HostFacts {
    /// Read the facts of the host saw runs on. Takes the environment and the folder saw runs in.
    /// Returns them.
    pub fn of_this_host(environment: Environment, working_folder: PathBuf) -> HostFacts {
        HostFacts {
            home: environment.home(),
            temp_folder: temp_folder(&environment),
            shared_temp_folder: shared_temp_folder(),
            other_shared_temp_folders: other_shared_temp_folders(),
            posix_install_prefixes: posix_install_prefixes(),
            working_folder,
            host_name: host_names::host_name(),
            user_name: host_names::login_name(&environment),
            windows: cfg!(windows),
            environment,
        }
    }
}

/// What a content scan of one folder found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderScan {
    /// How many files were read.
    pub files: usize,
    /// The worm markers confirmed in them.
    pub markers: Vec<String>,
    /// Whether every file was read in full and nothing was found.
    pub scanned_clean: bool,
    /// Whether the folder was too large to scan.
    pub too_large: bool,
    /// Whether part of the folder could not be read.
    pub partial: bool,
    /// What could not be read, each named once by its Python text.
    pub unread: Vec<SurrogateText>,
}

impl From<&FolderVerdict> for FolderScan {
    /// Read what a content scan of one folder found from the scan's account of it.
    fn from(verdict: &FolderVerdict) -> FolderScan {
        FolderScan {
            files: verdict.files,
            markers: verdict.markers.clone(),
            scanned_clean: verdict.scanned_clean,
            too_large: verdict.too_large,
            partial: verdict.partial,
            unread: verdict.unread.iter().map(SurrogateText::from).collect(),
        }
    }
}

/// The answers this check takes from the parts of saw that own them.
pub trait ArtifactJudges {
    /// Tell whether a saw harden control is in place at a location. Takes the location. Returns
    /// the answer, read back from the host.
    fn held_by_us(&self, location: &Path) -> bool {
        host_denial::held_by_us(location, &Environment::from_process())
    }
    /// Tell whether a folder holds a known worm's staging kit. Takes the folder. Returns the answer,
    /// or why the folder or its manifest could not be read.
    fn holds_a_kit(&self, folder: &Path) -> io::Result<bool>;
    /// List what saw harden moved aside from a location. Takes the location. Returns the entries,
    /// or why the folder they would be in could not be read.
    fn held_aside(&self, location: &Path) -> io::Result<Vec<PathBuf>>;
    /// List what saw harden could not finish removing from a location. Takes the location. Returns
    /// the entries, or why the folder they would be in could not be read.
    fn being_removed(&self, location: &Path) -> io::Result<Vec<PathBuf>>;
    /// Scan a folder's contents for worm markers. Takes the folder. Returns what it found, or the
    /// name of what stopped the scan.
    fn scan_folder(&self, folder: &Path) -> Result<FolderScan, String>;
}

/// Find a known worm's staging kit and the files its wave stages on a developer host. Takes the
/// host's facts, the answers other parts of saw give, and whether to scan what is found. Returns the
/// findings: the staging kit's first, then the staged files'.
pub fn check_host_artifacts(host: &HostFacts, judges: &dyn ArtifactJudges, verify: bool) -> Vec<HygieneIssue> {
    let (mut found, kit_unread) = staging_kits::staging_kit_findings(host, judges);
    found.extend(grading::graded_drop_files(host, judges, verify, &kit_unread));
    found
}

/// The label `saw audit` shows for this check.
pub const LABEL: &str = "host drop-files";

/// Run this check as one of the audit's checks. Takes the host's facts, the other parts' answers
/// and whether to scan what is found. Returns its outcome.
pub fn host_drop_files_outcome(host: &HostFacts, judges: &dyn ArtifactJudges, verify: bool) -> CheckOutcome {
    run_probe(LABEL, || Ok(check_host_artifacts(host, judges, verify)), None, true)
}
