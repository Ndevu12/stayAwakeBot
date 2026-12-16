//! Asks a repository where git runs its hooks from and reads its settings from.

use std::path::{Path, PathBuf};

use crate::calls::REV_PARSE_GIT_PATH;
use crate::{Git, Pass, Request};
use saw_platform::sandbox::paths::real_path;

/// Ask a repository where it executes from, as main's `exec_paths` does. Takes the git handle, the
/// pass the scan runs in (None for none) and the repository's folder. Returns the resolved hooks
/// folder and settings file, leaving out one that holds the whole working tree, and none where git
/// could not say.
pub fn exec_paths(git: &Git, pass: Option<&Pass>, repo: &Path) -> Vec<PathBuf> {
    let root = real_path(repo);
    let mut found = Vec::new();
    for what in ["hooks", "config"] {
        let request = Request::new(Some(repo), REV_PARSE_GIT_PATH.with(&[what]));
        let answer = match pass {
            Some(pass) => git.run_in(pass, &request),
            None => git.run(&request),
        };
        let Some(written) = answer.ok().filter(|done| done.succeeded()).and_then(|done| path_of(&done.stdout)) else {
            continue;
        };
        let here = real_path(&repo.join(written));
        if !holds_the_tree(&here, &root) && !found.contains(&here) {
            found.push(here);
        }
    }
    found
}

/// Ask a repository where git runs its hooks from, or none when git cannot say.
pub fn hooks_folder(git: &Git, repo: &Path) -> Option<PathBuf> {
    let done = git.run(&Request::new(Some(repo), REV_PARSE_GIT_PATH.with(&["hooks"]))).ok().filter(|done| done.succeeded())?;
    path_of(&done.stdout)
}

/// Tell whether a path is a repository's working tree or a folder above it. Takes the path and the
/// tree, both resolved. Returns the answer.
fn holds_the_tree(here: &Path, root: &Path) -> bool {
    root.starts_with(here)
}

/// Read the path git printed, without the white space around it. Takes git's output. Returns the
/// path, or None when it printed only white space.
fn path_of(output: &[u8]) -> Option<PathBuf> {
    let start = output.iter().position(|byte| !byte.is_ascii_whitespace())?;
    let end = output.iter().rposition(|byte| !byte.is_ascii_whitespace())?;
    Some(path_from_bytes(&output[start..=end]))
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}
