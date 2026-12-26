//! Reads the operator's global git settings as seen from a working tree, and the files they name.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::calls::CONFIG_GLOBAL_INCLUDED_LIST;
use crate::{Git, Request};

/// Read every key of the operator's global settings, lowercased the way git lists it, with the last
/// value git uses. Empty when there is none or it cannot be read.
pub(crate) fn global_settings(git: &Git, worktree: &Path) -> BTreeMap<String, String> {
    let listed = git.run(&Request::new(Some(worktree), CONFIG_GLOBAL_INCLUDED_LIST.call())).ok().filter(|done| done.succeeded()).map(|done| done.stdout).unwrap_or_default();
    let mut found = BTreeMap::new();
    for entry in String::from_utf8_lossy(&listed).split('\0') {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
        if !key.is_empty() {
            found.insert(key.to_string(), value.to_string());
        }
    }
    found
}

/// Expand a leading `~` to the operator's home folder, the text unchanged when it has none.
pub(crate) fn home_expanded(git: &Git, named: &str) -> Option<PathBuf> {
    match named.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => Some(home(git)?.join(rest.trim_start_matches(['/', '\\']))),
        Some(rest) => Some(of_an_account(rest).unwrap_or_else(|| PathBuf::from(named))),
        None => Some(PathBuf::from(named)),
    }
}

/// Write out a path that starts with the name of an account from that account's home folder, None
/// for a name no account has.
#[cfg(unix)]
fn of_an_account(rest: &str) -> Option<PathBuf> {
    let (name, below) = rest.split_once('/').unwrap_or((rest, ""));
    Some(saw_platform::account::account_by_name(name)?.home.join(below))
}

/// Leave a path that starts with the name of an account to git.
#[cfg(not(unix))]
fn of_an_account(_: &str) -> Option<PathBuf> {
    None
}

/// Find the operator's global ignore file when it exists: the one its global settings name, else
/// git's own place for it.
pub(crate) fn global_excludes_file(git: &Git, settings: &BTreeMap<String, String>) -> Option<PathBuf> {
    let named = settings.get("core.excludesfile").map(String::as_str).unwrap_or_default();
    let candidate = if !named.is_empty() {
        home_expanded(git, named)?
    } else {
        variable(git, "XDG_CONFIG_HOME").or_else(|| home(git).map(|home| home.join(".config")))?.join("git").join("ignore")
    };
    candidate.is_file().then_some(candidate)
}

/// Give the operator's home folder, None when the environment names none.
fn home(git: &Git) -> Option<PathBuf> {
    variable(git, if cfg!(windows) { "USERPROFILE" } else { "HOME" })
}

/// Give the path a variable of the operator's environment names, None when unset or empty.
fn variable(git: &Git, name: &str) -> Option<PathBuf> {
    git.inherited.get(OsStr::new(name)).filter(|value| !value.is_empty()).map(PathBuf::from)
}
