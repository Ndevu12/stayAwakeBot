//! The holding folder `saw govern` checks an update in: the entries saw puts there, its refusals,
//! its lock, and clearing it of saw's own entries.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::files::same_place;
use saw_platform::folder_lock::{self, FolderHold, HoldError, LOCK_NAME};
use saw_platform::sandbox::paths::real_path;

use crate::Git;
use crate::attributes::regular_file;
use crate::inside_a_repository::lies_inside_a_repository;

pub const REPOSITORY: &str = "repo.git";
pub const WORK_TREE: &str = "work";
pub const NO_HOOKS: &str = "no-hooks";
pub const STATE: &str = "state.json";
pub const STATE_BEING_WRITTEN: &str = "state.json.tmp";
const SAW_ENTRIES: [&str; 5] = [STATE, STATE_BEING_WRITTEN, REPOSITORY, WORK_TREE, NO_HOOKS];
const KEPT_ENTRIES: [&str; 1] = [LOCK_NAME];
const POINTS_AT: &[u8] = b"gitdir: ";
const MOST_POINTER_BYTES: u64 = 1 << 12;
/// How long a run waits for another run to let go of the holding folder.
pub const HOLD_WAIT: Duration = Duration::from_secs(30);

pub const OVERLAPS_THE_FOLDER: &str = "the holding directory must be outside the open folder";
pub const OUTSIDE_EVERY_REPOSITORY: &str = "the holding directory must be outside every git repository";
pub const HOLDS_OTHER_FILES: &str = "the holding directory holds files saw did not put there";
pub const NOT_A_FOLDER: &str = "the holding directory is not a folder";
pub const NOT_CLEARED: &str = "the holding directory could not be cleared";
pub const BUSY: &str = "another saw run is using this holding folder";

/// Refuse a holding folder inside any git repository, None when it lies outside every one.
pub fn in_a_repository(git: &Git, into: &Path) -> Option<&'static str> {
    lies_inside_a_repository(git, None, into).then_some(OUTSIDE_EVERY_REPOSITORY)
}

/// Refuse a holding folder that is one of the places, lies inside one or holds one.
pub fn overlaps(into: &Path, places: &[PathBuf]) -> Option<&'static str> {
    let holding = real_path(into);
    for place in places {
        let resolved = real_path(place);
        if resolved.ancestors().any(|step| same_place(&holding, step)) || holding.ancestors().skip(1).any(|step| same_place(&resolved, step)) {
            return Some(OVERLAPS_THE_FOLDER);
        }
    }
    None
}

/// Mark the holding repository and its work tree as ones this process may write.
pub fn claim(into: &Path) {
    for made in [into.join(REPOSITORY), into.join(WORK_TREE)] {
        if made.is_dir() {
            crate::own(&made);
        }
    }
}

/// Hold the holding folder for this run, waiting up to 30 seconds for another run to let go.
pub fn hold(into: &Path) -> Result<FolderHold, String> {
    folder_lock::hold(into, HOLD_WAIT).map_err(|error| match error {
        HoldError::Busy => BUSY.to_string(),
        HoldError::Unheld(error) => error.to_string(),
    })
}

/// Remove the entries saw puts in a holding folder, each by its name, and nothing else.
pub fn clear(git: &Git, into: &Path) -> Option<&'static str> {
    if fs::symlink_metadata(into).is_err() {
        return None;
    }
    if !into.is_dir() {
        return Some(NOT_A_FOLDER);
    }
    let Some(names) = entry_names(into) else { return Some(NOT_CLEARED) };
    if holds_what_saw_did_not_put(git, into, &names) {
        return Some(HOLDS_OTHER_FILES);
    }
    for name in SAW_ENTRIES.iter().filter(|name| names.contains(**name)) {
        if remove(&into.join(name)).is_err() {
            return Some(NOT_CLEARED);
        }
    }
    None
}

/// Refuse a holding folder that holds an entry saw does not put there.
pub fn holds_other_files(git: &Git, into: &Path) -> Option<&'static str> {
    let names = if into.is_dir() { entry_names(into) } else { Some(BTreeSet::new()) };
    match names {
        Some(names) if !holds_what_saw_did_not_put(git, into, &names) => None,
        _ => Some(HOLDS_OTHER_FILES),
    }
}

fn entry_names(folder: &Path) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(folder).ok()? {
        names.insert(entry.ok()?.file_name().to_string_lossy().into_owned());
    }
    Some(names)
}

/// Tell whether a holding folder holds a name saw does not use, or a repository under one of saw's
/// names other than the repository and working tree saw links to each other.
fn holds_what_saw_did_not_put(git: &Git, holding: &Path, names: &BTreeSet<String>) -> bool {
    if names.iter().any(|name| !SAW_ENTRIES.contains(&name.as_str()) && !KEPT_ENTRIES.contains(&name.as_str())) {
        return true;
    }
    let linked = links_its_working_tree(holding);
    for name in SAW_ENTRIES.iter().filter(|name| names.contains(**name)) {
        let entry = holding.join(name);
        if fs::symlink_metadata(&entry).is_ok_and(|found| found.file_type().is_symlink()) || !lies_inside_a_repository(git, None, &entry) {
            continue;
        }
        if !(linked && (*name == REPOSITORY || *name == WORK_TREE)) {
            return true;
        }
    }
    false
}

/// Tell whether the working tree in a holding folder points git at the repository beside it.
fn links_its_working_tree(holding: &Path) -> bool {
    let work = holding.join(WORK_TREE);
    if fs::symlink_metadata(&work).is_ok_and(|found| found.file_type().is_symlink()) {
        return false;
    }
    let Some(pointer) = regular_file(&work.join(".git"), MOST_POINTER_BYTES) else { return false };
    let Some(named) = pointer.strip_prefix(POINTS_AT) else { return false };
    let mut end = named.len();
    while end > 0 && matches!(named[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    let named = crate::working_tree::listings::native_path(&named[..end]).unwrap_or_default();
    let named = if named.is_absolute() { named } else { work.join(named) };
    same_place(&real_path(&named), &real_path(&holding.join(REPOSITORY)))
}

fn remove(entry: &Path) -> std::io::Result<()> {
    let found = fs::symlink_metadata(entry)?;
    if found.is_dir() { fs::remove_dir_all(entry) } else { fs::remove_file(entry) }
}
