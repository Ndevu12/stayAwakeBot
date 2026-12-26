//! Asks a repository where git runs its hooks from and reads its settings from.

use std::path::{Path, PathBuf};

use crate::calls::{CONFIG_HOOKS_PATHS, REV_PARSE_GIT_PATH};
use crate::{Git, Pass, Request};
use saw_platform::files::path_of_bytes_lossy;

/// Ask a repository where it runs its hooks and reads its settings from, each place followed with `resolved`.
/// One that holds the whole working tree is left out, and one git could not name.
pub fn exec_paths(git: &Git, pass: Option<&Pass>, repo: &Path, resolved: &dyn Fn(&Path) -> PathBuf) -> Vec<PathBuf> {
    let root = resolved(repo);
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
        let here = resolved(&repo.join(written));
        if !holds_the_tree(&here, &root) && !found.contains(&here) {
            found.push(here);
        }
    }
    found
}

/// Ask a repository for the path its settings name for the hooks, None when they name none or the last one is empty.
pub fn hooks_path_named(git: &Git, pass: Option<&Pass>, repo: &Path) -> Option<PathBuf> {
    let request = Request::new(Some(repo), CONFIG_HOOKS_PATHS.call());
    let answer = pass.map_or_else(|| git.run(&request), |pass| git.run_in(pass, &request));
    let done = answer.ok().filter(|done| done.succeeded())?;
    path_of(done.stdout.strip_suffix(b"\n")?.rsplit(|byte| *byte == b'\n').next()?)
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
    Some(path_of_bytes_lossy(&output[start..=end]))
}
