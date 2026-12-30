//! The bytes a run's policy is built from, read once: the config's and the signature database's.
//! A worker builds a policy of its own from them and reads nothing again.

use std::path::{Path, PathBuf};

use saw_detect::signatures::{SignatureError, Signatures, load_signatures, signature_file_bytes, signatures_from_file_bytes};
use saw_utils::data_value::Value;

use super::config_file::config_read;
use super::github_accounts::github_accounts;
use super::options::{Switches, UnusableSetting, scan_options};
use super::settings::{switch, worker_count};
use super::{Policy, unusable};

/// A file a policy is built from: the path the run names it by, the path it was read at, and its
/// bytes.
#[derive(Debug, Clone)]
pub(super) struct FileBytes {
    pub(super) named: PathBuf,
    pub(super) path: PathBuf,
    pub(super) bytes: Vec<u8>,
}

/// The bytes a run's policy is built from, with the folder and switches it was resolved with.
#[derive(Debug, Clone)]
pub struct PolicyBytes {
    pub(super) working_folder: PathBuf,
    pub(super) switches: Switches,
    pub(super) config: Option<FileBytes>,
    /// Whether the config is the one saw's hooks were installed with, not one named on the command line.
    pub(super) recorded: bool,
    pub(super) signatures: Option<FileBytes>,
}

/// Where a build takes a signature database file's bytes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SignatureBytes {
    /// Read the file, and keep its bytes.
    ReadFromDisk,
    /// Take the bytes kept when the run's policy was resolved.
    Kept,
}

impl PolicyBytes {
    /// Build the policy again from the bytes the run read, reading no file, or None where they give
    /// none.
    pub fn policy(&self) -> Option<Policy> {
        self.clone().built(&mut Vec::new(), SignatureBytes::Kept)
    }

    /// Name the signatures file the config names, None for a config that names none or cannot be read.
    pub(super) fn signatures_named(&self) -> Option<PathBuf> {
        let read = config_read(self.config.as_ref(), &mut Vec::new())?;
        match read.contents.as_ref()?.get("settings")?.get("signatures_path").filter(Value::is_truthy)? {
            Value::Text(named) => Some(self.beside_the_config(read.path.as_deref(), named)),
            _ => None,
        }
    }

    fn beside_the_config(&self, config: Option<&Path>, named: impl AsRef<Path>) -> PathBuf {
        config.and_then(Path::parent).unwrap_or(&self.working_folder).join(named)
    }

    /// Build the policy these bytes give, each notice added to a list, or None for a refusal.
    pub(super) fn built(mut self, notices: &mut Vec<String>, signature_bytes: SignatureBytes) -> Option<Policy> {
        let read = config_read(self.config.as_ref(), notices)?;
        let settings = read.contents.as_ref().and_then(|contents| contents.get("settings"));
        if settings.as_ref().is_some_and(|settings| settings.as_map().is_none()) {
            notices.push(unusable(&read.path, "settings"));
            return None;
        }
        let options = scan_options(settings.as_ref(), self.switches).map_err(|UnusableSetting(name)| notices.push(unusable(&read.path, name))).ok()?;
        let setting = |name: &str| settings.as_ref().and_then(|settings| settings.get(name));
        let signatures_path = match setting("signatures_path").filter(Value::is_truthy) {
            None => None,
            Some(Value::Text(path)) => Some(self.beside_the_config(read.path.as_deref(), path)),
            Some(_) => {
                notices.push(unusable(&read.path, "signatures_path"));
                return None;
            }
        };
        let signatures = self.signatures_at(signatures_path.as_deref(), signature_bytes).map_err(|error| notices.push(format!("error: {}", error.0))).ok()?;
        let signatures = if self.switches.without_test_signatures { signatures.without_tests() } else { signatures };
        let configured_local_targets = local_targets(read.contents.as_ref()).ok_or_else(|| unusable(&read.path, "targets"));
        let reports_dir = match setting("reports_dir").filter(Value::is_truthy) {
            None => Ok(None),
            Some(folder) => folder.as_text().map(|text| Some(text.to_string())).ok_or_else(|| unusable(&read.path, "reports_dir")),
        };
        let jobs = match self.switches.jobs {
            Some(count) => Some(count),
            None => worker_count(setting("jobs").as_ref()).map_err(|()| notices.push(unusable(&read.path, "jobs"))).ok()?,
        };
        let accounts = github_accounts(read.contents.as_ref(), &read.path);
        Some(Policy {
            jobs,
            requires_advisory_db: switch(setting("require_db").as_ref(), false),
            allowlist: read.contents.as_ref().and_then(|contents| contents.get("allowlist")).and_then(|rules| rules.as_list().map(|rules| rules.iter().collect())).unwrap_or_default(),
            config: read.path,
            options,
            signatures,
            configured_local_targets,
            github_accounts: accounts,
            reports_dir,
            bytes: self,
        })
    }

    /// Load the signature database at a path, the packaged one for None, its bytes read or kept as
    /// told.
    fn signatures_at(&mut self, path: Option<&Path>, signature_bytes: SignatureBytes) -> Result<Signatures, SignatureError> {
        let Some(path) = path else { return load_signatures(None) };
        if signature_bytes == SignatureBytes::ReadFromDisk {
            self.signatures = Some(FileBytes { named: path.to_path_buf(), path: path.to_path_buf(), bytes: signature_file_bytes(path)? });
        }
        match self.signatures.as_ref().filter(|kept| kept.path == path) {
            Some(kept) => signatures_from_file_bytes(&kept.bytes, &kept.path),
            None => Err(SignatureError(format!("{}: no bytes were kept for this file", path.display()))),
        }
    }
}

/// Read the local paths and patterns a config names in `targets.local`, or None for a value that is
/// not a list of text.
fn local_targets(contents: Option<&Value>) -> Option<Vec<String>> {
    let Some(targets) = contents.and_then(|contents| contents.get("targets")).filter(Value::is_truthy) else { return Some(Vec::new()) };
    targets.as_map()?;
    let Some(local) = targets.get("local").filter(Value::is_truthy) else { return Some(Vec::new()) };
    local.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect()
}
