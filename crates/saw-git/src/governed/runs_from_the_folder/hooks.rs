//! Finds the folder git runs a repository's hooks from and the changed paths that lie in it, names
//! compared the way that folder's filesystem compares them.

use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::characters::casefold;
use saw_utils::git_paths::{composed_path, decomposed};

use super::landing::{Landing, Ways};
use super::places::expanded;
use super::settings::top_of;
use crate::calls::{CONFIG_REPOSITORY_HOOKS_PATH, REV_PARSE_COMMON_DIR};
use crate::governed::text_of;
use crate::{Git, Request};
use saw_platform::files::same_file;

/// The most hook files read.
const MOST_FOLLOWED: usize = 500;

/// Find the folder git runs a repository's hooks from: `core.hooksPath` from the top when
/// relative, else the `hooks` of the git directory its working trees share. None when git could not say.
pub fn hooks_folder(git: &Git, repo: &Path) -> Option<PathBuf> {
    let top = top_of(git, repo)?;
    let configured = text_of(git, &Request::new(Some(repo), CONFIG_REPOSITORY_HOOKS_PATH.call()));
    if !configured.is_empty() {
        return Some(top.join(expanded(git, &configured)));
    }
    let shared = text_of(git, &Request::new(Some(repo), REV_PARSE_COMMON_DIR.call()));
    (!shared.is_empty()).then(|| repo.join(shared).join("hooks"))
}

/// Pick the files an update leaves in the folder git runs hooks from, before it or after it, the
/// links on the way there and the files linked hooks lead to. None when git could not say where.
pub fn hook_files(git: &Git, repo: &Path, landing: &Landing) -> Option<Vec<String>> {
    let folder = hooks_folder(git, repo)?;
    let to_folder = landing.ways_to(&folder);
    let written = landing.links_written().filter(|link| landing.within(link).is_some_and(|rel| to_folder.hold(&rel)));
    let to_hooks = links_in(&folder).into_iter().chain(written).map(|hook| landing.ways_to(&hook)).fold(Ways::default(), Ways::and);
    Some(landing.picked(&|changed| {
        let rel = changed.path.as_str();
        changed.leaves_a_file && (to_folder.go_through(rel) || to_folder.hold(rel) || to_hooks.go_through(rel))
    }))
}

/// List the links that lie in a folder.
fn links_in(folder: &Path) -> Vec<PathBuf> {
    let listed = fs::read_dir(folder).into_iter().flatten().flatten();
    listed.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink())).map(|entry| entry.path()).collect()
}

/// How the filesystem holding a folder tells names apart.
pub(super) struct NamesAlike {
    folds_case: bool,
    composes: bool,
}

impl NamesAlike {
    pub(super) fn below(folder: &Path) -> NamesAlike {
        NamesAlike { folds_case: case_folds(folder), composes: composes_names(folder) }
    }

    /// Write a path the same for every spelling the filesystem reads as one.
    pub(super) fn compared(&self, path: &Path) -> String {
        let spelled = path.to_string_lossy();
        let spelled = if self.composes { composed_path(&spelled, false) } else { spelled.into_owned() };
        if self.folds_case { casefold(&spelled) } else { spelled }
    }

    /// Give what a path holds below a folder, empty for the folder itself, None for a path outside it.
    pub(super) fn rest_below(&self, folder: &Path, path: &Path) -> Option<PathBuf> {
        let mut parts = path.components();
        for name in folder.components() {
            let part = parts.next()?;
            if part != name && self.compared(part.as_ref()) != self.compared(name.as_ref()) {
                return None;
            }
        }
        Some(parts.as_path().to_path_buf())
    }
}

/// List the hook files in a folder and below, samples left out.
pub fn hooks_in(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![folder.to_path_buf()];
    while let Some(here) = waiting.pop() {
        let Ok(listing) = fs::read_dir(&here) else { continue };
        for entry in listing.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                waiting.push(path);
            } else if path.is_file() && !entry.file_name().to_string_lossy().ends_with(".sample") {
                found.push(path);
                if found.len() >= MOST_FOLLOWED {
                    return found;
                }
            }
        }
    }
    found
}

/// Tell whether the filesystem holding a path reads names without regard to letter case, true
/// with no folder above it whose name has a cased letter.
pub fn case_folds(path: &Path) -> bool {
    let swapped = |name: &str| name.chars().map(|letter| if letter.is_lowercase() { letter.to_uppercase().collect::<String>() } else { letter.to_lowercase().collect() }).collect::<String>();
    other_spelling_is_the_same(path, &swapped)
}

/// Tell whether the filesystem holding a path reads a name and its other Unicode composition as
/// one, true with no folder above it whose name has two compositions.
pub fn composes_names(path: &Path) -> bool {
    other_spelling_is_the_same(path, &|name: &str| {
        let other = decomposed(name);
        if other == name { composed_path(name, false) } else { other }
    })
}

/// Tell whether the nearest folder whose name another spelling changes is the same folder spelled
/// that way, true when no folder above has such a name.
fn other_spelling_is_the_same(path: &Path, other: &dyn Fn(&str) -> String) -> bool {
    let mut probe = path.to_path_buf();
    while let Some(parent) = probe.parent().map(Path::to_path_buf) {
        if parent == probe {
            break;
        }
        let name = probe.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let spelled = other(&name);
        if spelled != name && probe.is_dir() {
            return same_file(&probe, &probe.with_file_name(spelled));
        }
        probe = parent;
    }
    true
}
