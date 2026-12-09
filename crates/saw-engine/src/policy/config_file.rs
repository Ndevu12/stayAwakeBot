//! Chooses the one config a run reads and reads it: the one named on the command line, else the
//! one saw's hooks were installed with, else none. A path the run names is read from the folder
//! it works in.

use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::yaml;

use super::allowlist_shape::{ALLOWLIST_SHAPE, applicable};

const CONFIG_IN_A_FOLDER: &str = "config/security.yml";

/// The config a run reads, and its contents.
pub(super) struct ConfigRead {
    pub(super) path: Option<PathBuf>,
    pub(super) contents: Option<Value>,
}

/// Read the config for a run. Takes the config named on the command line, the one saw's hooks were
/// installed with, the folder the run works in, what the run acts on, and the notices to add to.
/// Returns the config read, or None for a refusal.
pub(super) fn read_config(named: Option<&Path>, installed_with: Option<&Path>, working_folder: &Path, acts_on: &str, notices: &mut Vec<String>) -> Option<ConfigRead> {
    let path = match named {
        None => {
            if working_folder.join(CONFIG_IN_A_FOLDER).is_file() {
                notices.push(format!(
                    "note: {CONFIG_IN_A_FOLDER} in this directory was not read; saw reads only the config you name with -c, or the one you installed its hooks with."
                ));
            }
            match installed_with.filter(|path| path.is_absolute() && path.is_file()) {
                None => return Some(ConfigRead { path: None, contents: None }),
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
    let Some(contents) = contents_of(&found) else {
        notices.push(format!("error: config '{}' cannot be read. Correct it, or pass another with --config <path>.", path.display()));
        return None;
    };
    let contents = contents.filter(Value::is_truthy);
    if contents.as_ref().is_some_and(|contents| contents.as_map().is_none()) || !applicable(contents.as_ref().and_then(|contents| contents.get("allowlist")).as_ref()) {
        notices.push(format!("error: {ALLOWLIST_SHAPE}"));
        return None;
    }
    let rules = contents.as_ref().and_then(|contents| contents.get("allowlist")).filter(Value::is_truthy);
    if let Some(count) = rules.as_ref().and_then(|rules| rules.as_list()).map(|rules| rules.iter().count()) {
        notices.push(format!("config: {} ({count} allowlist rule(s) in effect)", path.display()));
    }
    Some(ConfigRead { path: Some(found), contents })
}

fn contents_of(path: &Path) -> Option<Option<Value>> {
    let text = String::from_utf8(fs::read(path).ok()?).ok()?;
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    yaml::load(&text).ok().map(Some)
}
