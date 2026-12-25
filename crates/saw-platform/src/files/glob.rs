//! Expands a shell pattern into the paths on disk it names, as Python's `glob.glob` does without
//! `recursive`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::os_text::{os_string_of_text, os_text};
use crate::shell_pattern::{self, Pattern};
use super::path_text::path_text;
use super::presence::anything_at;

const MAGIC: [char; 3] = ['*', '?', '['];

/// Expand a shell pattern into the paths on disk it names. Takes the pattern. Returns each path,
/// in the order the system lists them, and none for a pattern that names nothing.
pub fn glob(pattern: &Path) -> Vec<PathBuf> {
    expand(&path_text(pattern).code_points(), false).into_iter().map(PathBuf::from).collect()
}

/// Tell whether a pattern holds a wildcard. Takes the pattern. Returns the answer.
pub(super) fn has_magic(pattern: &str) -> bool {
    pattern.contains(MAGIC)
}

fn holds_magic(pattern: &[u32]) -> bool {
    pattern.iter().any(|point| MAGIC.iter().any(|magic| u32::from(*magic) == *point))
}

/// Give the operating system's name for part of a pattern.
fn named(part: &[u32]) -> OsString {
    os_string_of_text(&SurrogateText::from_code_points(part.to_vec())).unwrap_or_default()
}

fn expand(pattern: &[u32], folders_only: bool) -> Vec<OsString> {
    let (folder, name) = split(pattern);
    if !holds_magic(pattern) {
        let whole = named(pattern);
        let there = if name.is_empty() { is_folder(Path::new(&named(folder))) } else { anything_at(Path::new(&whole)) };
        return if there { vec![whole] } else { Vec::new() };
    }
    if folder.is_empty() {
        return matching_names(Path::new("."), name, folders_only);
    }
    let folders = if folder != pattern && holds_magic(folder) { expand(folder, true) } else { vec![named(folder)] };
    let mut found = Vec::new();
    for folder in folders {
        let names = if holds_magic(name) { matching_names(Path::new(&folder), name, folders_only) } else { literal_name(Path::new(&folder), &named(name)) };
        found.extend(names.into_iter().map(|each| joined(&folder, &each)));
    }
    found
}

/// List the names in a folder a wildcard pattern matches, a hidden name only for a hidden pattern.
/// Takes the folder, the pattern and whether to list folders alone. Returns the names, none for a
/// folder that cannot be listed.
fn matching_names(folder: &Path, pattern: &[u32], folders_only: bool) -> Vec<OsString> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    let dot = Some(&u32::from('.'));
    let hidden_too = pattern.first() == dot;
    let compiled = Pattern::of_code_points(&compared(pattern));
    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { break };
        if folders_only && !fs::metadata(entry.path()).is_ok_and(|found| found.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let points = os_text(&name).code_points();
        if (hidden_too || points.first() != dot) && compiled.matches_code_points(&compared(&points)) {
            names.push(name);
        }
    }
    names
}

/// Write a name or a pattern in the form this system compares names in.
fn compared(points: &[u32]) -> Vec<u32> {
    if !cfg!(windows) {
        return points.to_vec();
    }
    SurrogateText::from_code_points(points.to_vec()).view().replace('/', "\\").view().lowercase().code_points()
}

/// Name the one entry a literal name gives in a folder. Takes the folder and the name. Returns the
/// name when the entry exists, an empty name for a folder named with a trailing separator, else
/// none.
fn literal_name(folder: &Path, name: &OsStr) -> Vec<OsString> {
    let there = if name.is_empty() { is_folder(folder) } else { anything_at(&folder.join(name)) };
    if there { vec![name.to_os_string()] } else { Vec::new() }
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
fn split(path: &[u32]) -> (&[u32], &[u32]) {
    let separates = |point: &u32| SEPARATORS.iter().any(|separator| u32::from(*separator) == *point);
    let anchor = anchor_length(path);
    let cut = path[anchor..].iter().rposition(separates).map_or(anchor, |at| anchor + at + 1);
    let (head, name) = path.split_at(cut);
    let kept = head[anchor..].iter().rposition(|point| !separates(point)).map_or(anchor, |at| anchor + at + 1);
    (if kept == 0 { head } else { &head[..kept] }, name)
}

/// Measure the drive and root a Windows path starts with.
#[cfg(windows)]
fn anchor_length(path: &[u32]) -> usize {
    let drive = match Path::new(&named(path)).components().next() {
        Some(std::path::Component::Prefix(prefix)) => os_text(prefix.as_os_str()).code_points().len(),
        _ => 0,
    };
    drive + usize::from(path.get(drive).is_some_and(|point| SEPARATORS.iter().any(|separator| u32::from(*separator) == *point)))
}

/// Measure the drive and root a path starts with. Takes the path. Returns none.
#[cfg(not(windows))]
fn anchor_length(_path: &[u32]) -> usize {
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
