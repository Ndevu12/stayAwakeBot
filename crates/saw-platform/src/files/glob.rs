//! Expands a shell pattern into the paths on disk it names, as Python's `glob.glob` does without
//! `recursive`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use crate::shell_pattern;

const MAGIC: [char; 3] = ['*', '?', '['];

/// Expand a shell pattern into the paths on disk it names. Takes the pattern. Returns each path,
/// in the order the system lists them, and none for a pattern that names nothing.
pub fn glob(pattern: &str) -> Vec<PathBuf> {
    expand(pattern, false).into_iter().map(PathBuf::from).collect()
}

/// Tell whether a pattern holds a wildcard. Takes the pattern. Returns the answer.
pub(super) fn has_magic(pattern: &str) -> bool {
    pattern.contains(MAGIC)
}

fn expand(pattern: &str, folders_only: bool) -> Vec<OsString> {
    let (folder, name) = split(pattern);
    if !has_magic(pattern) {
        let there = if name.is_empty() { is_folder(Path::new(folder)) } else { lexists(Path::new(pattern)) };
        return if there { vec![OsString::from(pattern)] } else { Vec::new() };
    }
    if folder.is_empty() {
        return matching_names(Path::new("."), name, folders_only);
    }
    let folders = if folder != pattern && has_magic(folder) { expand(folder, true) } else { vec![OsString::from(folder)] };
    let mut found = Vec::new();
    for folder in folders {
        let names = if has_magic(name) { matching_names(Path::new(&folder), name, folders_only) } else { literal_name(Path::new(&folder), name) };
        found.extend(names.into_iter().map(|each| joined(&folder, &each)));
    }
    found
}

/// List the names in a folder a wildcard pattern matches, a hidden name only for a hidden pattern.
/// Takes the folder, the pattern and whether to list folders alone. Returns the names, none for a
/// folder that cannot be listed.
fn matching_names(folder: &Path, pattern: &str, folders_only: bool) -> Vec<OsString> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    let hidden_too = pattern.starts_with('.');
    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { break };
        if folders_only && !fs::metadata(entry.path()).is_ok_and(|found| found.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let text = name_text(&name);
        if (hidden_too || !text.starts_with('.')) && name_matches(&text, pattern) {
            names.push(name);
        }
    }
    names
}

/// Name the one entry a literal name gives in a folder. Takes the folder and the name. Returns the
/// name when the entry exists, an empty name for a folder named with a trailing separator, else
/// none.
fn literal_name(folder: &Path, name: &str) -> Vec<OsString> {
    let there = if name.is_empty() { is_folder(folder) } else { lexists(&folder.join(name)) };
    if there { vec![OsString::from(name)] } else { Vec::new() }
}

pub(super) fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn is_folder(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|found| found.is_dir())
}

/// Give the text a pattern is matched against for a name. Takes the name. Returns its text, each
/// byte that is not UTF-8 written U+FFFD.
#[cfg(unix)]
pub(super) fn name_text(name: &OsStr) -> String {
    crate::files::path_text(Path::new(name)).with_surrogates_replaced()
}

/// Give the text a pattern is matched against for a name. Takes the name. Returns its text.
#[cfg(not(unix))]
pub(super) fn name_text(name: &OsStr) -> String {
    name.to_string_lossy().into_owned()
}

#[cfg(not(windows))]
pub(super) fn name_matches(name: &str, pattern: &str) -> bool {
    shell_pattern::matches(name, pattern)
}

#[cfg(windows)]
pub(super) fn name_matches(name: &str, pattern: &str) -> bool {
    shell_pattern::matches_windows(name, pattern)
}

#[cfg(not(windows))]
const SEPARATORS: [char; 1] = ['/'];

#[cfg(windows)]
const SEPARATORS: [char; 2] = ['\\', '/'];

/// Split a path into its folder and its last name as `os.path.split` does. Takes the path. Returns
/// the folder, its trailing separators dropped unless it is all separators, and the name.
fn split(path: &str) -> (&str, &str) {
    let anchor = anchor_length(path);
    let cut = path[anchor..].rfind(SEPARATORS).map_or(anchor, |at| anchor + at + 1);
    let (head, name) = path.split_at(cut);
    let trimmed = head[anchor..].trim_end_matches(SEPARATORS);
    if trimmed.is_empty() && !head[..anchor].is_empty() {
        return (&head[..anchor], name);
    }
    let kept = if trimmed.is_empty() { head } else { &head[..anchor + trimmed.len()] };
    (kept, name)
}

/// Measure the drive and root a Windows path starts with. Takes the path. Returns their length in
/// bytes.
#[cfg(windows)]
fn anchor_length(path: &str) -> usize {
    let drive = match Path::new(path).components().next() {
        Some(std::path::Component::Prefix(prefix)) => prefix.as_os_str().len(),
        _ => 0,
    };
    drive + usize::from(path[drive..].starts_with(SEPARATORS))
}

/// Measure the drive and root a path starts with. Takes the path. Returns none.
#[cfg(not(windows))]
fn anchor_length(_path: &str) -> usize {
    0
}

/// Join a folder and a name as `os.path.join` does. Takes them. Returns the path.
fn joined(folder: &OsStr, name: &OsStr) -> OsString {
    let mut path = folder.to_os_string();
    let text = folder.to_string_lossy();
    if !text.is_empty() && !text.ends_with(SEPARATORS) && !(cfg!(windows) && text.ends_with(':')) {
        path.push(std::path::MAIN_SEPARATOR_STR);
    }
    path.push(name);
    path
}
