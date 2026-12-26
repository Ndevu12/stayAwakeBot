//! Picks the changed paths that git reads the operator's own settings through: a settings file, a
//! file one includes, or a link on the way, before the update and after it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::files::{links_on_the_way, path_of_bytes};
use saw_platform::sandbox::paths::real_path;

use super::hooks::NamesAlike;
use super::places::expanded;
use super::settings::{includes, listed_settings, top_of};
use crate::Git;
use crate::governed::FileChange;
use crate::governed::written::read_blobs;
use crate::history::reads::SYMLINK_MODE;

/// The variables that name a home folder.
const HOMES: &[&str] = if cfg!(windows) { &["HOME", "USERPROFILE"] } else { &["HOME"] };

/// Pick the changed paths git reads the operator's own settings through, before the update or
/// after it. The new files are read from `root`. None when git could not answer.
pub fn own_settings_files(git: &Git, repo: &Path, root: &Path, changes: &[FileChange]) -> Option<Vec<String>> {
    let top = real_path(&top_of(git, repo)?);
    let names = NamesAlike::below(&top);
    let compared = |parts: &str| names.compared(Path::new(parts));
    let within = |at: &Path| at.strip_prefix(&top).ok().map(|rest| compared(&joined(rest)));
    let changed: Vec<(String, String)> = changes.iter().map(|change| String::from_utf8_lossy(&change.path).into_owned()).map(|rel| (compared(&rel), rel)).collect();
    let links = new_links(git, root, changes)?;
    let left: BTreeMap<&str, Option<&PathBuf>> = changed.iter().zip(changes).map(|((rel, _), change)| (rel.as_str(), links.get(&change.path))).collect();
    let as_it_is = |at: &Path| fs::read_link(at).ok();
    let as_left = |at: &Path| match within(at).and_then(|rel| left.get(rel.as_str())) {
        Some(link) => link.cloned(),
        None => as_it_is(at),
    };
    let (mut read, mut read_in_any_folder) = (Vec::new(), Vec::new());
    for place in places(git).into_iter().chain(included(git, repo)?) {
        if place.is_relative() {
            read_in_any_folder.push(compared(&joined(&place)));
        }
        let place = top.join(place);
        read.extend(read_through(&place, &as_it_is).into_iter().chain(read_through(&place, &as_left)).filter_map(|at| within(&at)));
    }
    let in_any_folder = |rel: &str| read_in_any_folder.iter().any(|read| rel.strip_suffix(read.as_str()).is_some_and(|above| above.is_empty() || above.ends_with('/')));
    Some(changed.into_iter().filter(|(rel, _)| read.contains(rel) || in_any_folder(rel)).map(|(_, named)| named).collect())
}

/// Read where each link the update writes leads, by its path, None when git could not.
fn new_links(git: &Git, root: &Path, changes: &[FileChange]) -> Option<BTreeMap<Vec<u8>, PathBuf>> {
    let links: Vec<&FileChange> = changes.iter().filter(|change| change.mode == SYMLINK_MODE).collect();
    if links.is_empty() {
        return Some(BTreeMap::new());
    }
    let targets = read_blobs(git, root, &links.iter().map(|link| link.blob.clone()).collect::<Vec<_>>());
    links.into_iter().map(|link| Some((link.path.clone(), path_of_bytes(targets.get(&link.blob)?)?))).collect()
}

/// List each link met on the way to a place, and where the way ends.
fn read_through(place: &Path, target_of: &dyn Fn(&Path) -> Option<PathBuf>) -> Vec<PathBuf> {
    let last = RefCell::new(None);
    let mut met = links_on_the_way(place, &|at| {
        last.replace(Some(at.to_path_buf()));
        target_of(at)
    });
    met.extend(last.into_inner());
    met
}

/// List where git looks for the operator's settings files.
fn places(git: &Git) -> Vec<PathBuf> {
    let named = |name: &str| git.inherited.get(OsStr::new(name)).filter(|value| !value.is_empty()).map(PathBuf::from);
    let homes: Vec<PathBuf> = HOMES.iter().filter_map(|name| named(name)).collect();
    let configurations = named("XDG_CONFIG_HOME").into_iter().chain(homes.iter().map(|home| home.join(".config")));
    let mut found: Vec<PathBuf> = configurations.map(|folder| folder.join("git/config")).collect();
    found.extend(homes.iter().map(|home| home.join(".gitconfig")));
    found.extend(["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"].iter().filter_map(|name| named(name)));
    found
}

/// List the files the settings of a folder include, whether they are there or not, None when git
/// could not list the settings.
fn included(git: &Git, repo: &Path) -> Option<Vec<PathBuf>> {
    let listed = listed_settings(git, repo)?;
    let named = |(key, value, beside): (String, Option<String>, PathBuf)| includes(&key).then(|| beside.join(expanded(git, &value.unwrap_or_default())));
    Some(listed.into_iter().filter_map(named).collect())
}

/// Write the named parts of a path with `/` between them, each `.` and `..` left out.
fn joined(path: &Path) -> String {
    let parts = path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy()),
        _ => None,
    });
    parts.collect::<Vec<_>>().join("/")
}
