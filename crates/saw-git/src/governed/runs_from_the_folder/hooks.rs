//! Finds the folder git runs a repository's hooks from and the changed paths that lie in it, names
//! compared the way that folder's filesystem compares them.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::real_path;
use saw_utils::characters::casefold;
use saw_utils::git_paths::{composed_path, decomposed};

use super::places::{expanded, normalised};
use super::settings::{git_dir_of, top_of};
use crate::calls::CONFIG_REPOSITORY_HOOKS_PATH;
use crate::governed::text_of;
use crate::{Git, Request};

/// The most hook files read.
const MOST_FOLLOWED: usize = 500;

/// Find the folder git runs a repository's hooks from: `core.hooksPath` from the top when
/// relative, else the git directory's `hooks`. None when git could not say.
pub fn hooks_folder(git: &Git, repo: &Path) -> Option<PathBuf> {
    let top = top_of(git, repo)?;
    let configured = text_of(git, &Request::new(Some(repo), CONFIG_REPOSITORY_HOOKS_PATH.call()));
    let git_dir = git_dir_of(git, repo)?;
    Some(top.join(if configured.is_empty() { git_dir.join("hooks") } else { expanded(git, &configured) }))
}

/// Pick the paths that lie in the folder git runs hooks from. None when git could not say where.
pub fn hook_files(git: &Git, repo: &Path, paths: &[String]) -> Option<Vec<String>> {
    let top = top_of(git, repo)?;
    let folder = hooks_folder(git, repo)?;
    let (folds, composes) = (case_folds(&folder), composes_names(&folder));
    let compared = |path: &Path| {
        let spelled = path.to_string_lossy();
        let spelled = if composes { composed_path(&spelled, false) } else { spelled.into_owned() };
        if folds { casefold(&spelled) } else { spelled }
    };
    let hooks = compared(&real_path(&folder));
    let inside = format!("{}{}", hooks.trim_end_matches(std::path::MAIN_SEPARATOR), std::path::MAIN_SEPARATOR);
    Some(paths.iter().filter(|rel| {
        let at = compared(&normalised(&top.join(rel.as_str())));
        at == hooks || at.starts_with(&inside)
    }).cloned().collect())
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

/// Tell whether two paths name one file.
#[cfg(unix)]
fn same_file(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(one), fs::metadata(other)) {
        (Ok(one), Ok(other)) => one.dev() == other.dev() && one.ino() == other.ino(),
        _ => false,
    }
}

/// Tell whether two paths name one file.
#[cfg(not(unix))]
fn same_file(one: &Path, other: &Path) -> bool {
    matches!((fs::canonicalize(one), fs::canonicalize(other)), (Ok(one), Ok(other)) if one == other)
}
