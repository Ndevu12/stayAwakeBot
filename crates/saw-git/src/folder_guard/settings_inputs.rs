//! Names every file that decides a repository's settings and where git finds it: those git lists,
//! those includes name, there or not, the operator's settings files and the repository's own.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::locate::{self, Found};
use super::{git, paths, Environment, Located};

const FILE_ORIGIN: &str = "file:";
const COMMAND_LINE_ORIGIN: &str = "command line:";
const INCLUDE_KEY: &str = "include.path";
const WORK_TREE_KEY: &str = "core.worktree";
const CONDITIONAL_INCLUDE: (&str, &str) = ("includeif.", ".path");
const HOME_PREFIX: &str = "~/";
const GIT_PREFIX: &str = "%(prefix)";
const REPOSITORY_FILES: [&str; 6] = ["config", "config.worktree", "HEAD", "commondir", "gitdir", "info/attributes"];
const DISCOVERY_FILES: [&str; 2] = [".git", "HEAD"];

/// List every file that decides the repository's settings and where git finds it, none when git
/// names a settings source that is not a file, or an include saw cannot place.
pub(super) fn read(git: &git::Git, located: &Located, environ: &Environment) -> Option<BTreeSet<PathBuf>> {
    let listed = git.answer(&locate::reading_settings(&located.command, &located.place, &["config", "--list", "--show-origin", "--show-scope", "-z"]));
    let named_from = located.found.top.as_deref().unwrap_or(&located.found.git_dir);
    let mut inputs = from_listing(listed.succeeded()?, named_from, environ)?;
    inputs.extend(git.scope_files()?);
    inputs.extend(around_the_repository(&located.place, &located.found));
    Some(inputs)
}

/// List the files a `--show-origin` listing names, from the working tree's top or else the git
/// directory, and those its includes name. None when a file it names is not there.
fn from_listing(listing: &[u8], named_from: &Path, environ: &Environment) -> Option<BTreeSet<PathBuf>> {
    let listed = std::str::from_utf8(listing).ok()?;
    let fields: Vec<&str> = listed.split('\0').collect();
    let mut inputs = BTreeSet::new();
    for triple in fields.chunks_exact(3) {
        let (origin, entry) = (triple[1], triple[2]);
        let origin_file = match origin.strip_prefix(FILE_ORIGIN) {
            Some(file) => Some(named_from.join(file)).filter(|file| paths::lexists(file)),
            None if origin == COMMAND_LINE_ORIGIN => None,
            None => return None,
        };
        if origin.starts_with(FILE_ORIGIN) && origin_file.is_none() {
            return None;
        }
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        if key.eq_ignore_ascii_case(WORK_TREE_KEY) {
            return None;
        }
        if names_an_include(key) {
            inputs.insert(included(value, origin_file.as_deref(), environ)?);
        }
        inputs.extend(origin_file);
    }
    Some(inputs)
}

fn names_an_include(key: &str) -> bool {
    let key = key.to_lowercase();
    let (section, name) = CONDITIONAL_INCLUDE;
    key == INCLUDE_KEY || (key.starts_with(section) && key.ends_with(name))
}

/// Place the file an include names: from the home folder, as written, or beside the file that
/// names it. None for one saw cannot place.
fn included(value: &str, origin_file: Option<&Path>, environ: &Environment) -> Option<PathBuf> {
    if value.starts_with(GIT_PREFIX) || (value.starts_with('~') && !value.starts_with(HOME_PREFIX)) {
        return None;
    }
    if value.starts_with(HOME_PREFIX) {
        return Some(PathBuf::from(paths::expand_user(value, environ))).filter(|path| path.is_absolute());
    }
    let named = Path::new(value);
    if named.is_absolute() {
        return Some(named.to_path_buf());
    }
    Some(origin_file?.parent()?.join(named))
}

/// List the files git finds the repository by from the place, up to the top of its working tree,
/// and the repository's own settings, branch and attributes files.
fn around_the_repository(place: &Path, found: &Found) -> Vec<PathBuf> {
    let mut inputs = Vec::new();
    let stop = found.top.as_deref().map(paths::real_path);
    for at in paths::real_path(place).ancestors() {
        inputs.extend(DISCOVERY_FILES.iter().map(|name| at.join(name)));
        if stop.as_deref() == Some(at) {
            break;
        }
    }
    for folder in [&found.git_dir, &found.common_dir] {
        inputs.extend(REPOSITORY_FILES.iter().map(|name| folder.join(name)));
    }
    inputs
}
