//! Chooses the one config a run reads and reads it: the one named on the command line, else the
//! one saw's hooks were installed with, else none. A path the run names is read from the folder
//! it works in.

use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::yaml;

use super::allowlist_shape::{ALLOWLIST_SHAPE, applicable};
use super::config_keys::{alerts_without_effect, unknown_keys};
use super::policy_bytes::FileBytes;

const CONFIG_IN_A_FOLDER: &str = "config/security.yml";

/// The config a run reads, and its contents.
pub(super) struct ConfigRead {
    pub(super) path: Option<PathBuf>,
    pub(super) contents: Option<Value>,
}

/// What becomes of a config with keys saw does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnknownKeys {
    /// The run does not start.
    Refused,
    /// The rest of the config is in effect, with a notice.
    Told,
}

/// Choose the config a run reads and read its bytes, each notice added to a list: None inside for
/// no config, None for a refusal.
pub(super) fn chosen_config(named: Option<&Path>, installed_with: Option<&Path>, working_folder: &Path, acts_on: &str, notices: &mut Vec<String>) -> Option<Option<FileBytes>> {
    let path = match named {
        None => {
            if working_folder.join(CONFIG_IN_A_FOLDER).is_file() {
                notices.push(format!(
                    "note: {CONFIG_IN_A_FOLDER} in this directory was not read; saw reads only the config you name with -c, or the one you installed its hooks with."
                ));
            }
            match installed_with.filter(|path| path.is_absolute() && path.is_file()) {
                None => return Some(None),
                Some(path) => path,
            }
        }
        Some(path) if !working_folder.join(path).is_file() => {
            notices.push(format!("error: config '{}' not found. Pass --config <path>, or omit it to act on {acts_on}.", path.display()));
            return None;
        }
        Some(path) => path,
    };
    let found = working_folder.join(path);
    let Ok(bytes) = fs::read(&found) else {
        notices.push(unreadable(path));
        return None;
    };
    Some(Some(FileBytes { named: path.to_path_buf(), path: found, bytes }))
}

/// Tell of each key of a config that saw does not know and of a section with no effect, or None for a refusal. A config that
/// cannot be read passes.
pub(super) fn keys_known(config: Option<&FileBytes>, unknown: UnknownKeys, notices: &mut Vec<String>) -> Option<()> {
    let Some((config, contents)) = config.and_then(|config| Some((config, contents_of(&config.bytes)??))) else { return Some(()) };
    let named = config.named.display();
    notices.extend(alerts_without_effect(&contents).map(|said| format!("warning: config '{named}' {said}")));
    let Some(said) = unknown_keys(&contents) else { return Some(()) };
    match unknown {
        UnknownKeys::Refused => {
            notices.push(format!("error: config '{named}' {said}, or pass another with --config <path>."));
            None
        }
        UnknownKeys::Told => {
            notices.push(format!("warning: config '{named}' {said}. Until then, saw leaves that part out."));
            Some(())
        }
    }
}

/// Read the contents of the config a run chose from its bytes, each notice added to a list, or None
/// for a refusal.
pub(super) fn config_read(config: Option<&FileBytes>, notices: &mut Vec<String>) -> Option<ConfigRead> {
    let Some(config) = config else { return Some(ConfigRead { path: None, contents: None }) };
    let Some(contents) = contents_of(&config.bytes) else {
        notices.push(unreadable(&config.named));
        return None;
    };
    let contents = contents.filter(Value::is_truthy);
    if contents.as_ref().is_some_and(|contents| contents.as_map().is_none()) || !applicable(contents.as_ref().and_then(|contents| contents.get("allowlist")).as_ref()) {
        notices.push(format!("error: {ALLOWLIST_SHAPE}"));
        return None;
    }
    let rules = contents.as_ref().and_then(|contents| contents.get("allowlist")).filter(Value::is_truthy);
    if let Some(count) = rules.as_ref().and_then(|rules| rules.as_list()).map(|rules| rules.iter().count()) {
        notices.push(format!("config: {} ({count} allowlist rule(s) in effect)", config.named.display()));
    }
    Some(ConfigRead { path: Some(config.path.clone()), contents })
}

fn contents_of(bytes: &[u8]) -> Option<Option<Value>> {
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    yaml::load(&text).ok().map(Some)
}

fn unreadable(named: &Path) -> String {
    format!("error: config '{}' cannot be read. Correct it, or pass another with --config <path>.", named.display())
}
