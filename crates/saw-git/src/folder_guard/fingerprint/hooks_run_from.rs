//! Tells whether the hooks folder a fingerprint covers is the one git runs hooks from for a command.

use std::path::{Path, PathBuf};

use super::super::locate::Found;
use super::super::paths;
use super::Environment;

/// Tell whether git resolves the hooks folder `core.hooksPath` names against the folder the
/// fingerprint covers, for any command run where this one runs: true for a full path or none.
pub(super) fn covers_the_hooks_git_runs(hooks_path: Option<&str>, found: &Found, environ: &Environment) -> bool {
    let Some(value) = hooks_path else { return true };
    if Path::new(&paths::expand_user(value, environ)).is_absolute() {
        return true;
    }
    let covered: &PathBuf = found.top.as_ref().unwrap_or(&found.git_dir);
    (found.inside_the_work_tree && found.top.is_some()) || paths::real_path(&found.place) == paths::real_path(covered)
}
