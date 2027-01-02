//! Expands a pattern of names under a folder into the paths on disk it names, as Python's
//! `pathlib.Path.glob` does without `**`: a wildcard matches hidden names too, and a folder that
//! cannot be listed gives no match, or is handed back when the caller asks and a name the pattern
//! spells out reached it.

use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use super::glob::{has_magic, name_matches, name_text};
use super::top_down::names_a_folder;
use super::presence::anything_at;

/// Expand a pattern of names, split on `/`, under a folder. Takes the folder and the pattern.
/// Returns each path it names, in the order the system lists them, none for a pattern that names
/// nothing.
pub fn glob_under(folder: &Path, pattern: &str) -> Vec<PathBuf> {
    glob_under_noting_named_unlistable(folder, pattern, &mut Vec::new())
}

/// Expand a pattern as `glob_under` does, and name once each folder a name the pattern spells out
/// reached that is there but cannot be listed or entered.
pub fn glob_under_noting_named_unlistable(folder: &Path, pattern: &str, unlistable: &mut Vec<PathBuf>) -> Vec<PathBuf> {
    let parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let mut expansion = Expansion { base: folder, found: Vec::new(), unlistable };
    expansion.select(folder.to_path_buf(), &parts, false, folder);
    expansion.found
}

/// One pattern's expansion under a folder: the paths it names and the folders that stopped it.
struct Expansion<'a> {
    base: &'a Path,
    found: Vec<PathBuf>,
    unlistable: &'a mut Vec<PathBuf>,
}

impl Expansion<'_> {
    /// Add the paths the remaining names select under a path, known to exist or not, below the last
    /// folder a wildcard chose.
    fn select(&mut self, path: PathBuf, parts: &[&str], exists: bool, chosen: &Path) {
        let Some((part, rest)) = parts.split_first() else {
            match if exists { Ok(()) } else { fs::symlink_metadata(&path).map(drop) } {
                Ok(()) => self.found.push(path),
                Err(error) => self.note_stopped(&path, &error, chosen),
            }
            return;
        };
        if !has_magic(part) {
            self.select(path.join(part), rest, false, chosen);
            return;
        }
        let entries = match listed(&path) {
            Ok(entries) => entries,
            Err(error) => return self.note_stopped(&path, &error, chosen),
        };
        for (name, leads_to_a_folder) in entries {
            if *part != "*" && !name_matches(&name_text(&name), part) {
                continue;
            }
            if rest.is_empty() {
                self.found.push(path.join(&name));
            } else if leads_to_a_folder {
                let picked = path.join(&name);
                self.select(picked.clone(), rest, true, &picked);
            }
        }
    }

    /// Name once the nearest folder at or above a path that is there, when an error other than absence
    /// stopped the path being read and that folder lies below the last folder a wildcard chose.
    fn note_stopped(&mut self, path: &Path, error: &io::Error, chosen: &Path) {
        if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
            return;
        }
        let present = path.ancestors().take_while(|folder| folder.starts_with(self.base)).find(|folder| anything_at(folder)).unwrap_or(self.base);
        if present == chosen || !present.starts_with(chosen) {
            return;
        }
        if !self.unlistable.iter().any(|named| named == present) {
            self.unlistable.push(present.to_path_buf());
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
