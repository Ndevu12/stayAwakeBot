//! Finds the repositories under the folders the paths and globs of a request name.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::files::walk_folders;
use saw_git::exec_surface::places::parent;
use saw_platform::sandbox::paths::{expand_user, real_path, tidy};

use super::LocalPlanner;
use crate::policy::{Coverage, FolderReading};
use super::repository::holds_git;
use saw_platform::files::presence::anything_at;

/// The repositories a walk found, and the folders it could not list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Discovered {
    pub repositories: Vec<PathBuf>,
    pub unreadable: Vec<PathBuf>,
}

impl LocalPlanner<'_> {
    /// Find every repository under the folders some paths or globs name. Walks each named folder, or
    /// the folder above a path that is not there, down to the first repository on each branch,
    /// leaving out the scan's left-out folder names. Takes the patterns. Returns each repository
    /// once, resolved, in walk order, with each folder the walk could not list.
    pub fn discover_local_repos(&self, patterns: &[String]) -> Discovered {
        let mut found = Discovered::default();
        let mut seen = HashSet::new();
        for pattern in patterns {
            let Some(start) = self.walk_start(pattern) else { continue };
            let mut visit = |folder: &Path, folders: &mut Vec<OsString>| {
                self.deadline.stop_if_passed();
                if holds_git(folder) || self.is_a_repository(folder) {
                    let repository = real_path(folder);
                    if seen.insert(repository.clone()) {
                        found.repositories.push(repository);
                    }
                    folders.clear();
                } else {
                    let by_name = Coverage::by_name(&self.options);
                    folders.retain(|name| !name.to_str().is_some_and(|name| by_name.folder(Path::new(name), name) != FolderReading::Read));
                }
            };
            walk_folders(&start, &mut visit, &mut |folder, _| found.unreadable.push(tidy(folder.to_path_buf())));
        }
        found
    }

    /// Find where the walk for a pattern starts: the pattern up to its first `*`, else the folder
    /// above that. Takes the pattern. Returns the folder, none for a pattern neither names.
    fn walk_start(&self, pattern: &str) -> Option<PathBuf> {
        let expanded = expand_user(pattern, &self.home);
        let text = expanded.to_string_lossy();
        let named = match text.split_once('*') {
            None if !text.is_empty() => tidy(expanded.clone()),
            Some((before, _)) if !before.is_empty() => tidy(PathBuf::from(before)),
            _ => PathBuf::from("/"),
        };
        [named.clone(), parent(&named)].into_iter().find(|start| anything_at(start))
    }
}
