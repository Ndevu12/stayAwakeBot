//! Picks the changed paths that git reads the operator's own settings through: a settings file, a
//! file one includes, or a link on the way.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::landing::{Landing, Ways};
use super::places::expanded;
use super::settings::{includes, listed_settings};
use crate::Git;
use crate::governed::asked::settings_in_file;

/// The variables that name a home folder.
const HOMES: &[&str] = if cfg!(windows) { &["HOME", "USERPROFILE"] } else { &["HOME"] };

/// The files git reads the settings of the whole machine from, by how it was installed.
pub const MACHINE_SETTINGS_FILES: [&str; 3] = ["/etc/gitconfig", "/usr/local/etc/gitconfig", "/opt/homebrew/etc/gitconfig"];

/// The most included files followed.
const MOST_INCLUDED: usize = 200;

/// Pick the changed paths git reads the operator's own settings through, before the update or
/// after it. None when git could not answer.
pub fn own_settings_files(git: &Git, repo: &Path, landing: &Landing) -> Option<Vec<String>> {
    let (mut to_settings, mut read_in_any_folder) = (Ways::default(), Vec::new());
    for place in places(git).into_iter().chain(included(git, repo)?) {
        if !place.has_root() {
            read_in_any_folder.push(landing.compared(&place));
        }
        to_settings = to_settings.and(landing.ways_to(&place));
    }
    let in_any_folder = |rel: &str| read_in_any_folder.iter().any(|read| rel.strip_suffix(read.as_str()).is_some_and(|above| above.is_empty() || above.ends_with('/')));
    Some(landing.picked(&|changed| to_settings.go_through(&changed.path) || in_any_folder(&changed.path)))
}

/// List where git looks for the operator's settings files.
fn places(git: &Git) -> Vec<PathBuf> {
    let named = |name: &str| git.inherited.get(OsStr::new(name)).filter(|value| !value.is_empty()).map(PathBuf::from);
    let homes: Vec<PathBuf> = HOMES.iter().filter_map(|name| named(name)).collect();
    let configurations = named("XDG_CONFIG_HOME").into_iter().chain(homes.iter().map(|home| home.join(".config")));
    let mut found: Vec<PathBuf> = configurations.map(|folder| folder.join("git/config")).collect();
    found.extend(homes.iter().map(|home| home.join(".gitconfig")));
    found.extend(MACHINE_SETTINGS_FILES.iter().map(PathBuf::from));
    found.extend(["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"].iter().filter_map(|name| named(name)));
    found
}

/// List the files the settings of a folder include and those they include in turn, whether they are
/// there and apply now or not. None when git could not list the settings.
fn included(git: &Git, repo: &Path) -> Option<BTreeSet<PathBuf>> {
    let named = |key: &str, value: Option<String>, beside: &Path| includes(key).then(|| beside.join(expanded(git, &value.unwrap_or_default())));
    let mut waiting: Vec<PathBuf> = listed_settings(git, repo)?.into_iter().filter_map(|(key, value, beside)| named(&key, value, &beside)).collect();
    let mut found = BTreeSet::new();
    while let Some(file) = waiting.pop().filter(|_| found.len() < MOST_INCLUDED) {
        if found.contains(&file) {
            continue;
        }
        if file.is_file() && let Some(beside) = file.parent() {
            waiting.extend(settings_in_file(git, &file).into_iter().filter_map(|(key, value)| named(&key, value, beside)));
        }
        found.insert(file);
    }
    Some(found)
}
