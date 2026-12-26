//! Lists the index entries that differ between what a commit stores and what a fix's folders hold now.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use saw_engine::planner::HeldApart;
use saw_git::Git;
use saw_git::history::object_hash::names_blob;
use saw_git::working_tree::listed_entries::{Entries, path_key};
use saw_git::working_tree::saved_branch::store_blob;
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use super::checkout_files::{LINK, made_as_a_link, place_in, stored_files, stored_name};
use super::fix_folders::{FixFolder, FixFolders};
use crate::remediation::changes::ROLLBACK_DIR;

/// List the index entries that turn what a commit stores into what the folders hold. None when a file could not be read or stored.
pub(super) fn changed_entries(git: &Git, repo: &Path, folders: &FixFolders, stored: &Entries) -> Option<Vec<Vec<u8>>> {
    let mut changed = Vec::new();
    for (path, mode, object) in stored_files(stored) {
        let folder = folders.holding(path);
        let at = place_in(&folder.dir, path)?;
        if fs::symlink_metadata(&at).is_err() {
            changed.push(index_entry("0", &"0".repeat(object.len()), path)?);
            continue;
        }
        let held = Held::read(folder, &at)?;
        let now = held.mode_in_place_of(mode);
        if now != mode || !names_blob(object, &held.bytes) {
            changed.push(index_entry(now, &store_blob(git, repo, held.bytes)?, path)?);
        }
    }
    let key = path_key(git, repo);
    let known: BTreeSet<SurrogateText> = stored.keys().map(&key).collect();
    for folder in folders.all() {
        let mut present = Vec::new();
        names_below(&folder.dir, &folder.dir, &mut present);
        let new: Vec<&SurrogateText> = present.iter().filter(|path| !known.contains(&key(path)) && !spells_a_stored_name(&folder.dir, path, &present, stored)).collect();
        for path in new {
            let held = Held::read(folder, &place_in(&folder.dir, path)?)?;
            let object = store_blob(git, repo, held.bytes)?;
            changed.push(index_entry(held.mode, &object, path)?);
        }
    }
    Some(changed)
}

/// Give each stored file the first folder cannot hold, with its content of this moment. A file taken out is left out, and a file git could not store again keeps its stored content.
pub(super) fn files_held_apart(git: &Git, repo: &Path, folders: &FixFolders, stored: &Entries) -> Vec<HeldApart> {
    let apart: BTreeSet<&SurrogateText> = folders.held_apart().collect();
    let now = |path: &SurrogateText, mode: &str, object: &str| {
        let folder = folders.holding(path);
        let held = Held::read(folder, &place_in(&folder.dir, path)?)?;
        let object = if names_blob(object, &held.bytes) { object.to_string() } else { store_blob(git, repo, held.bytes.clone())? };
        Some((held.mode_in_place_of(mode).to_string(), object))
    };
    let taken_out = |path: &SurrogateText| place_in(&folders.holding(path).dir, path).is_some_and(|at| fs::symlink_metadata(at).is_err());
    stored_files(stored)
        .filter(|(path, ..)| apart.contains(path) && !taken_out(path))
        .map(|(path, mode, object)| {
            let (mode, object) = now(path, mode, object).unwrap_or_else(|| (mode.to_string(), object.to_string()));
            HeldApart { path: path.clone(), mode, object }
        })
        .collect()
}

/// Tell whether a file in the folder is a stored one the disk lists in other letters.
fn spells_a_stored_name(folder: &Path, path: &SurrogateText, present: &[SurrogateText], stored: &Entries) -> bool {
    let folded = |name: &SurrogateText| name.as_str().map(|text| composed_path(text, true));
    let wanted = folded(path);
    let found_there = |name: &SurrogateText| place_in(folder, name).is_some_and(|place| fs::symlink_metadata(place).is_ok());
    wanted.is_some() && stored.keys().any(|name| folded(name) == wanted && !present.contains(name) && found_there(name))
}

/// Store a file and give the index entry that sets it, None for one equal to what is stored or that could not be stored.
pub(super) fn entry_of(git: &Git, repo: &Path, folder: &FixFolder, at: &Path, path: &SurrogateText, stored: Option<&(String, String)>) -> Option<Vec<u8>> {
    let held = Held::read(folder, at)?;
    let mode = stored.map_or("100644", |(mode, _)| held.mode_in_place_of(mode));
    let object = store_blob(git, repo, held.bytes)?;
    (stored != Some(&(mode.to_string(), object.clone()))).then(|| index_entry(mode, &object, path))?
}

/// Write one line of the listing git sets index entries from, None for a path git cannot store.
fn index_entry(mode: &str, object: &str, path: &SurrogateText) -> Option<Vec<u8>> {
    let mut line = format!("{mode} {object}\t").into_bytes();
    line.extend(encoded(path)?);
    Some(line)
}

/// A file or link in the folder: the mode git would store it under, and its content.
struct Held {
    mode: &'static str,
    bytes: Vec<u8>,
}

impl Held {
    /// Read what a place in a folder holds, a link with the target git stores for it.
    fn read(folder: &FixFolder, at: &Path) -> Option<Held> {
        let meta = fs::symlink_metadata(at).ok()?;
        if meta.file_type().is_symlink() {
            return Some(Held { mode: LINK, bytes: encoded(&os_text(folder.stored_target(at, fs::read_link(at).ok()?).as_os_str()))? });
        }
        Some(Held { mode: if executable(&meta) { "100755" } else { "100644" }, bytes: fs::read(at).ok()? })
    }

    /// The mode to store this under where `stored` was: the stored one, unless a link and a file changed places.
    fn mode_in_place_of<'m>(&self, stored: &'m str) -> &'m str
    where
        'static: 'm,
    {
        if (self.mode == LINK) == made_as_a_link(stored) { stored } else { self.mode }
    }
}

/// Name each file and link under a folder, git's store and the rollback copies left out.
fn names_below(top: &Path, folder: &Path, found: &mut Vec<SurrogateText>) {
    let Ok(listed) = fs::read_dir(folder) else { return };
    for item in listed.flatten() {
        let path = item.path();
        let Some(name) = stored_name(top, &path) else { continue };
        if name.view().is_one_of(&[".git", ROLLBACK_DIR]) {
            continue;
        }
        if item.file_type().is_ok_and(|kind| kind.is_dir()) {
            names_below(top, &path, found);
        } else {
            found.push(name);
        }
    }
}

#[cfg(unix)]
fn executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &fs::Metadata) -> bool {
    false
}
