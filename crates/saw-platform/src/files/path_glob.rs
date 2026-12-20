//! Expands a pattern of names under a folder into the paths on disk it names, as Python's
//! `pathlib.Path.glob` does without `**`: a wildcard matches hidden names too, and a folder that
//! cannot be listed gives no match.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use super::glob::{has_magic, name_matches, name_text};
use super::top_down::names_a_folder;
use super::presence::anything_at;

/// Expand a pattern of names, split on `/`, under a folder. Takes the folder and the pattern.
/// Returns each path it names, in the order the system lists them, none for a pattern that names
/// nothing.
pub fn glob_under(folder: &Path, pattern: &str) -> Vec<PathBuf> {
    let parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let mut found = Vec::new();
    select(folder.to_path_buf(), &parts, false, &mut found);
    found
}

/// Add the paths the remaining names select under a path. Takes the path, the names, whether the
/// path is already known to exist, and where the paths go.
fn select(path: PathBuf, parts: &[&str], exists: bool, found: &mut Vec<PathBuf>) {
    let Some((part, rest)) = parts.split_first() else {
        if exists || anything_at(&path) {
            found.push(path);
        }
        return;
    };
    if !has_magic(part) {
        select(path.join(part), rest, false, found);
        return;
    }
    let Ok(entries) = listed(&path) else { return };
    for (name, leads_to_a_folder) in entries {
        if *part != "*" && !name_matches(&name_text(&name), part) {
            continue;
        }
        if rest.is_empty() {
            found.push(path.join(&name));
        } else if leads_to_a_folder {
            select(path.join(&name), rest, true, found);
        }
    }
}

/// List a folder whole before anything under it is read. Takes the folder. Returns each name with
/// whether it leads to a folder, a link followed, or the error that stopped the listing.
fn listed(folder: &Path) -> std::io::Result<Vec<(OsString, bool)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        entries.push((entry.file_name(), names_a_folder(&entry)));
    }
    Ok(entries)
}
