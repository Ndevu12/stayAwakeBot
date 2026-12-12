//! Tells whether a folder is a repository, and finds the repository a folder lies in.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::programs::git::exec_surface::config::Reader;
use saw_platform::programs::git::waiting::is_git_directory;
use saw_platform::programs::git::{Context, Request};
use saw_platform::sandbox::paths::real_path;

use super::LocalPlanner;

const BARE_QUESTION: &[&str] = &["rev-parse", "--is-bare-repository"];

impl LocalPlanner<'_> {
    /// Tell whether a folder is a repository. Takes the folder. Returns true for a folder holding a
    /// `.git` that names a git directory, and for a git directory git takes as bare or gives no
    /// answer about.
    pub fn is_a_repository(&self, folder: &Path) -> bool {
        if holds_git(folder) && !Reader::new(self.git, self.pass).links_to_no_git_directory(folder) {
            return true;
        }
        is_git_directory(folder) && self.is_bare_repository(folder) != Some(false)
    }

    /// Find the nearest folder, the given one or one above it, that is a repository. Takes the
    /// folder. Returns that repository's folder, else the given folder, resolved.
    pub fn enclosing_repo_root(&self, start: &Path) -> PathBuf {
        let start = real_path(start);
        match start.ancestors().find(|folder| self.is_a_repository(folder)) {
            Some(repository) => repository.to_path_buf(),
            None => start,
        }
    }

    /// Ask git whether a folder is a bare repository. Takes the folder. Returns its answer, None for
    /// none.
    pub fn is_bare_repository(&self, folder: &Path) -> Option<bool> {
        let request = Request::new(Context::Untrusted, Some(folder), BARE_QUESTION);
        let asked = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        let done = asked.ok()?;
        done.succeeded().then(|| String::from_utf8_lossy(&done.stdout).trim() == "true")
    }
}

/// Tell whether a folder holds a `.git`, a link there followed. Takes the folder. Returns the
/// answer, no for one that cannot be looked at.
pub(super) fn holds_git(folder: &Path) -> bool {
    fs::metadata(folder.join(".git")).is_ok()
}

/// Tell whether anything is at a path, a broken link included. Takes the path. Returns the answer.
pub(super) fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
