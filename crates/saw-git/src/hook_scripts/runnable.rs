//! Finds the hooks saw installs whose `saw` does not run when git runs them.

use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::{read_regular, Follow};
use saw_platform::programs::on_path::{program_on_path, runnable_file};

use super::{saw_command, EVENTS};

/// List the hooks saw installs in a folder whose `saw` does not run when git runs them for a
/// repository, or for none, each with the `saw` it names.
pub fn copies_that_cannot_run(hooks: &Path, runs_in: Option<&Path>, environment: &Environment) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for event in EVENTS {
        let path = hooks.join(event);
        if std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
            continue;
        }
        let Ok(bytes) = read_regular(&path, u64::MAX, Follow::NoLinks, None) else { continue };
        let Ok(Some(command)) = saw_command(&String::from_utf8_lossy(&bytes)) else { continue };
        let Some(saw) = command.first() else { continue };
        if runs_as_git_runs_it(saw, runs_in, environment) == Some(false) {
            found.push((path, saw.clone()));
        }
    }
    found
}

/// Tell whether a program a hook names runs when git runs the hook: a bare name through PATH, a
/// relative path from the repository the hook runs in. Gives None for a relative path with no repository.
fn runs_as_git_runs_it(program: &str, runs_in: Option<&Path>, environment: &Environment) -> Option<bool> {
    let named = Path::new(program);
    if named.is_absolute() {
        return Some(runnable_file(named));
    }
    if !program.contains(std::path::MAIN_SEPARATOR) && !program.contains('/') {
        return Some(program_on_path(program, environment).is_some());
    }
    runs_in.map(|repository| runnable_file(&repository.join(program)))
}
