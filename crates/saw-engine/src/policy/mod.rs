//! The one resolver of the policy a run judges under: the config it reads, the signatures, the
//! allowlist and the reading settings. Every command takes its policy from here.

pub mod advisory_cache;
mod advisory_database;
pub mod advisory_update;
mod allowlist_shape;
mod build_identity;
mod config_file;
mod fingerprint;
mod options;
mod settings;
mod words;

use std::path::{Path, PathBuf};

use saw_detect::signatures::{SignatureError, Signatures, load_signatures};
use saw_utils::data_value::Value;

pub use advisory_database::AdvisoryDatabase;
pub use allowlist_shape::ALLOWLIST_SHAPE;
pub use build_identity::{BuildIdentity, this_target};
pub use fingerprint::PolicyFingerprint;
pub use options::{ScanOptions, Switches};
pub use words::signature_words;

use options::{UnusableSetting, scan_options};
use settings::{switch, worker_count};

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
    reports_dir: Result<Option<String>, String>,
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

    /// Return whether the config makes a run stop when the advisory database cannot be used.
    pub fn requires_advisory_db(&self) -> bool {
        self.requires_advisory_db
    }

    /// Return the signatures.
    pub fn signatures(&self) -> &Signatures {
        &self.signatures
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
    let read = config_file::read_config(request.named_config, request.installed_with, request.working_folder, request.acts_on, notices)?;
    let settings = read.contents.as_ref().and_then(|contents| contents.get("settings"));
    if settings.as_ref().is_some_and(|settings| settings.as_map().is_none()) {
        notices.push(unusable(&read.path, "settings"));
        return None;
    }
    let options = scan_options(settings.as_ref(), request.switches).map_err(|UnusableSetting(name)| notices.push(unusable(&read.path, name))).ok()?;
    let setting = |name: &str| settings.as_ref().and_then(|settings| settings.get(name));
    let signatures_path = match setting("signatures_path").filter(Value::is_truthy) {
        None => None,
        Some(Value::Text(path)) => Some(request.working_folder.join(path)),
        Some(_) => {
            notices.push(unusable(&read.path, "signatures_path"));
            return None;
        }
    };
    let signatures = load_signatures(signatures_path.as_deref()).map_err(|error| notices.push(format!("error: {}", error.0))).ok()?;
    let configured_local_targets = local_targets(read.contents.as_ref()).ok_or_else(|| unusable(&read.path, "targets"));
    let reports_dir = match setting("reports_dir").filter(Value::is_truthy) {
        None => Ok(None),
        Some(folder) => folder.as_text().map(|text| Some(text.to_string())).ok_or_else(|| unusable(&read.path, "reports_dir")),
    };
    let jobs = match request.switches.jobs {
        Some(count) => Some(count),
        None => worker_count(setting("jobs").as_ref()).map_err(|()| notices.push(unusable(&read.path, "jobs"))).ok()?,
    };
    Some(Policy {
        jobs,
        requires_advisory_db: switch(setting("require_db").as_ref(), false),
        allowlist: read.contents.as_ref().and_then(|contents| contents.get("allowlist")).and_then(|rules| rules.as_list().map(|rules| rules.iter().collect())).unwrap_or_default(),
        config: read.path,
        options,
        signatures,
        configured_local_targets,
        reports_dir,
    })
}

/// Read the local targets a config names in `targets.local`. Takes the config's contents. Returns
/// the paths and patterns, or None for a value that is not a list of text.
fn local_targets(contents: Option<&Value>) -> Option<Vec<String>> {
    let Some(targets) = contents.and_then(|contents| contents.get("targets")).filter(Value::is_truthy) else { return Some(Vec::new()) };
    targets.as_map()?;
    let Some(local) = targets.get("local").filter(Value::is_truthy) else { return Some(Vec::new()) };
    local.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect()
}

fn unusable(config: &Option<PathBuf>, setting: &str) -> String {
    let named = config.as_ref().map_or_else(String::new, |path| format!(" in '{}'", path.display()));
    format!("error: the config setting `{setting}`{named} cannot be used. Correct it, or pass another with --config <path>.")
}
