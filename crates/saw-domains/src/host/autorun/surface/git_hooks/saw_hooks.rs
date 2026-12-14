//! Answers what grading asks about the git hooks saw installs.

use std::path::{Path, PathBuf};

use saw_git::hook_scripts::{claims_to_be_saws, is_exactly_saws};

use crate::host::autorun::grade::SawHookScripts;

/// Tells grading whether a hook is one saw installs, and whether it sits in saw's own hooks folder.
/// A search that stops counts against the hook: it is not pristine and it claims to be saw's.
pub struct SawHooks {
    hooks_folder: PathBuf,
}

impl SawHooks {
    /// Build the answers. Takes saw's own hooks folder. Returns them.
    pub fn new(hooks_folder: PathBuf) -> SawHooks {
        SawHooks { hooks_folder }
    }
}

/// Tell whether two paths name the same place: the same file when both exist, else the same
/// resolved path, else the same text. Takes both. Returns the answer.
fn same_place(first: &Path, second: &Path) -> bool {
    if first.exists() && second.exists() {
        if let (Ok(a), Ok(b)) = (saw_platform::files::identity(first, saw_platform::files::Follow::Links), saw_platform::files::identity(second, saw_platform::files::Follow::Links)) {
            return a == b;
        }
        return first == second;
    }
    saw_platform::sandbox::paths::real_path(first) == saw_platform::sandbox::paths::real_path(second)
}

impl SawHookScripts for SawHooks {
    fn is_pristine(&self, script: &str) -> bool {
        is_exactly_saws(script).unwrap_or(false)
    }

    fn claims_ours(&self, script: &str) -> bool {
        claims_to_be_saws(script).unwrap_or(true)
    }

    fn in_managed_dir(&self, path: &Path) -> bool {
        path.parent().is_some_and(|parent| same_place(parent, &self.hooks_folder))
    }
}
