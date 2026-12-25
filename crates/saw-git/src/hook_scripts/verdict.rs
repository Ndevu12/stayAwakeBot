//! Tells what a file in a hooks folder is to saw: exactly the hook saw installs, an earlier one, one
//! naming another saw, one that claims to be saw's and is not, someone else's, or nothing.

use std::path::Path;

use saw_platform::files::{read_regular, Follow};
use saw_platform::system_programs::is_runnable;

use super::{claims_to_be_saws, event_of, render, render_earlier};

/// What a file in a hooks folder is to saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookVerdict {
    /// Exactly the hook saw installs with the expected `saw` and config, and runnable.
    Pristine,
    /// Shaped like saw's hook but naming another saw or config, or not runnable.
    Stale,
    /// Exactly the hook an earlier saw installed with the expected `saw` and config.
    Outdated,
    /// Claims to be saw's hook and is not, or serves another event than its name.
    Altered,
    /// Not saw's.
    Foreign,
    /// Nothing there.
    Absent,
}

impl HookVerdict {
    /// Tell whether the file is a hook saw installs, current or earlier.
    pub fn is_saws_own(self) -> bool {
        matches!(self, HookVerdict::Pristine | HookVerdict::Outdated)
    }
}

/// Judge a file in a hooks folder against the `saw` and config saw's hooks are expected to run.
pub fn verdict(path: &Path, saw: &str, config: Option<&str>) -> HookVerdict {
    let found = std::fs::symlink_metadata(path);
    let is_link = found.as_ref().is_ok_and(|found| found.file_type().is_symlink());
    if is_link || !std::fs::metadata(path).is_ok_and(|found| found.is_file()) {
        return if !is_link && std::fs::metadata(path).is_err() && found.is_err() { HookVerdict::Absent } else { HookVerdict::Foreign };
    }
    let Ok(bytes) = std::fs::read(path) else { return HookVerdict::Foreign };
    let text = String::from_utf8_lossy(&bytes);
    let event = match event_of(&text) {
        Ok(event) => event,
        Err(_) => return HookVerdict::Altered,
    };
    let Some(event) = event else {
        return if claims_to_be_saws(&text).unwrap_or(true) { HookVerdict::Altered } else { HookVerdict::Foreign };
    };
    if path.file_name().and_then(|name| name.to_str()) != Some(event.as_str()) {
        return HookVerdict::Altered;
    }
    if !is_runnable(path) {
        return HookVerdict::Stale;
    }
    if render(&event, saw, config).is_some_and(|written| written == text) {
        return HookVerdict::Pristine;
    }
    if render_earlier(&event, saw, config).iter().any(|written| *written == text) { HookVerdict::Outdated } else { HookVerdict::Stale }
}

/// Tell whether a path is a regular file carrying the header line of a hook saw installs.
pub fn is_saws_hook_file(path: &Path) -> bool {
    match read_regular(path, u64::MAX, Follow::NoLinks, None) {
        Ok(bytes) => claims_to_be_saws(&String::from_utf8_lossy(&bytes)).unwrap_or(true),
        Err(_) => false,
    }
}
