//! The one resolver of the policy a run judges under: the config it reads, the signatures, the
//! allowlist and the reading settings. Every command takes its policy from here.

pub mod advisory_cache;
mod advisory_database;
pub mod advisory_update;
mod allowlist_shape;
mod build_identity;
mod config_file;
mod config_keys;
mod config_usable;
pub mod coverage;
mod fingerprint;
mod github_accounts;
mod options;
mod policy_bytes;
mod recorded_config;
mod settings;
mod words;

use std::path::{Path, PathBuf};

use saw_detect::signatures::{SignatureError, Signatures, load_signatures};
use saw_utils::data_value::Value;

pub use advisory_database::AdvisoryDatabase;
pub use allowlist_shape::ALLOWLIST_SHAPE;
pub use config_usable::config_usable;
pub use coverage::{COVERAGE_RULE, Coverage, FolderReading};
pub use build_identity::{BuildIdentity, this_target};
pub use fingerprint::PolicyFingerprint;
pub use github_accounts::GithubAccounts;
pub use options::{ScanOptions, Switches};
pub use policy_bytes::PolicyBytes;
pub use recorded_config::{JudgedRepository, RecordedFiles, ResolvedForFolders, left_out_notice, resolve_for_folders, resolve_unless_held};
pub use words::signature_words;

use config_file::UnknownKeys;
use policy_bytes::SignatureBytes;

/// The matcher groups that read a repository, its history or what is installed beside a file's own content.
const BEYOND_A_FILES_OWN_CONTENT: [&str; 3] = ["git-history", "dependency-audit", "installed-package-audit"];

/// What a run asks of the resolver.
#[derive(Debug, Clone)]
pub struct PolicyRequest<'a> {
    /// The config named on the command line.
    pub named_config: Option<&'a Path>,
    /// The config saw's hooks were installed with.
    pub installed_with: Option<&'a Path>,
    /// The folder the run works in.
    pub working_folder: &'a Path,
    /// What the run acts on, in the run's own words.
    pub acts_on: &'a str,
    pub switches: Switches,
}

/// The policy a run judges under. Only the resolver makes one.
#[derive(Debug)]
pub struct Policy {
    config: Option<PathBuf>,
    options: ScanOptions,
    jobs: Option<u64>,
    requires_advisory_db: bool,
    signatures: Signatures,
    allowlist: Vec<Value>,
    configured_local_targets: Result<Vec<String>, String>,
    github_accounts: GithubAccounts,
    reports_dir: Result<Option<String>, String>,
    bytes: PolicyBytes,
}

impl Policy {
    /// Return the path of the config read.
    pub fn config(&self) -> Option<&Path> {
        self.config.as_deref()
    }

    /// Return what every examination reads, and how.
    pub fn options(&self) -> &ScanOptions {
        &self.options
    }

    /// Return the worker count the config sets.
    pub fn jobs(&self) -> Option<u64> {
        self.jobs
    }

    /// Return the bytes the policy was built from, which build it again on another thread.
    pub fn bytes(&self) -> &PolicyBytes {
        &self.bytes
    }

    /// Return whether the config makes a run stop when the advisory database cannot be used.
    pub fn requires_advisory_db(&self) -> bool {
        self.requires_advisory_db
    }

    /// Return the signatures.
    pub fn signatures(&self) -> &Signatures {
        &self.signatures
    }

    /// Give the signatures of the matchers that judge a file by its own content alone.
    pub fn payload_signatures(&self) -> Signatures {
        self.signatures.only(|name| !BEYOND_A_FILES_OWN_CONTENT.contains(&name))
    }

    /// Return the allowlist rules.
    pub fn allowlist(&self) -> &[Value] {
        &self.allowlist
    }

    /// Return the folder the config's settings name for report files, if any. Returns the notice
    /// for a setting that is not text.
    pub fn reports_dir(&self) -> Result<Option<&str>, &str> {
        self.reports_dir.as_ref().map(Option::as_deref).map_err(String::as_str)
    }

    /// Return the local paths and patterns the config names for a run that names none. Returns
    /// them, or the error to show when the config names them in a form that cannot be used.
    pub fn configured_local_targets(&self) -> Result<&[String], &str> {
        self.configured_local_targets.as_deref().map_err(String::as_str)
    }

    /// Return the GitHub users and organizations the config names for a remote run to list.
    pub fn github_accounts(&self) -> &GithubAccounts {
        &self.github_accounts
    }
}

/// What the resolver answers: the notices for the operator, in order, and the policy. A refusal has
/// no policy, and its last notice is the error.
#[derive(Debug)]
pub struct Resolution {
    pub notices: Vec<String>,
    pub policy: Option<Policy>,
}

/// Load the signatures saw ships, whatever a config names. Returns them, or why they are malformed.
pub fn packaged_signatures() -> Result<Signatures, SignatureError> {
    load_signatures(None)
}

/// Resolve the policy of a run. Takes the request. Returns the resolution.
pub fn resolve(request: &PolicyRequest) -> Resolution {
    let mut notices = Vec::new();
    let policy = policy_of(request, &mut notices);
    Resolution { notices, policy }
}

fn policy_of(request: &PolicyRequest, notices: &mut Vec<String>) -> Option<Policy> {
    let unknown_keys = if request.named_config.is_some() { UnknownKeys::Refused } else { UnknownKeys::Told };
    bytes_of(request, unknown_keys, notices)?.built(notices, SignatureBytes::ReadFromDisk)
}

/// Read the config a run chose, each notice added to a list, or None for a refusal.
fn bytes_of(request: &PolicyRequest, unknown_keys: UnknownKeys, notices: &mut Vec<String>) -> Option<PolicyBytes> {
    let config = config_file::chosen_config(request.named_config, request.installed_with, request.working_folder, request.acts_on, notices)?;
    config_file::keys_known(config.as_ref(), unknown_keys, notices)?;
    let recorded = request.named_config.is_none() && config.is_some();
    Some(PolicyBytes { working_folder: request.working_folder.to_path_buf(), switches: request.switches, config, recorded, signatures: None })
}

fn unusable(config: &Option<PathBuf>, setting: &str) -> String {
    let named = config.as_ref().map_or_else(String::new, |path| format!(" in '{}'", path.display()));
    format!("error: the config setting `{setting}`{named} cannot be used. Correct it, or pass another with --config <path>.")
}
