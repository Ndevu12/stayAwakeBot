//! Names the files git reads for the operator's global and system settings, from git-config(1), and
//! tells whether one is there but cannot be read.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::{Grade, exists, grade, is_regular_file};

/// The folder git's own build names for the system settings when git is installed under `/usr`.
const USR_PREFIX: &str = "/usr";
const USR_SYSTEM_SETTINGS: &str = "/etc/gitconfig";

fn set<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(String::as_str).filter(|value| !value.is_empty())
}

fn turned_on(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// List the global settings files git reads: `GIT_CONFIG_GLOBAL` when set, else
/// `$XDG_CONFIG_HOME/git/config` (`~/.config/git/config` without it) and `~/.gitconfig`. Takes the
/// environment git runs in. Returns the files.
pub fn global_settings_files(env: &BTreeMap<String, String>) -> Vec<PathBuf> {
    if let Some(named) = set(env, "GIT_CONFIG_GLOBAL") {
        return vec![PathBuf::from(named)];
    }
    let home = set(env, "HOME").or_else(|| set(env, "USERPROFILE")).map(PathBuf::from);
    let xdg = set(env, "XDG_CONFIG_HOME").map(|folder| Path::new(folder).join("git").join("config"));
    let xdg = xdg.or_else(|| home.as_ref().map(|home| home.join(".config").join("git").join("config")));
    xdg.into_iter().chain(home.map(|home| home.join(".gitconfig"))).collect()
}

/// Name the system settings file git reads: none under `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_SYSTEM`
/// when set, else `etc/gitconfig` under the folder that holds git's `bin`, which is `/etc/gitconfig`
/// for a git under `/usr`. Takes the environment git runs in and the git program. Returns the file,
/// or none.
pub fn system_settings_file(env: &BTreeMap<String, String>, git: &Path) -> Option<PathBuf> {
    if set(env, "GIT_CONFIG_NOSYSTEM").is_some_and(turned_on) {
        return None;
    }
    if let Some(named) = set(env, "GIT_CONFIG_SYSTEM") {
        return Some(PathBuf::from(named));
    }
    let prefix = git.parent()?.parent()?;
    Some(if prefix == Path::new(USR_PREFIX) { PathBuf::from(USR_SYSTEM_SETTINGS) } else { prefix.join("etc").join("gitconfig") })
}

/// Tell whether something other than a readable regular file is at a settings file's path. Takes
/// the path. Returns the answer, false when nothing is there.
pub fn there_but_unreadable(path: &Path) -> bool {
    match exists(path) {
        Ok(false) => false,
        Err(_) => true,
        Ok(true) => grade(path) != Grade::Readable || !is_regular_file(path).unwrap_or(false),
    }
}
