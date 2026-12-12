//! Walks a folder top-down as Python's `os.walk` does, the caller choosing the folders to enter.

use std::ffi::OsString;
use std::fs::{self, DirEntry};
use std::io;
use std::path::Path;

/// Walk a folder top-down without entering a linked folder: visit each folder before the folders
/// under it, in the order the system lists them. Takes the folder to start at, the visitor, given
/// each folder and the names of the folders in it to keep the ones to enter, and the receiver of
/// each folder that could not be listed, with the error.
pub fn walk_folders(start: &Path, visit: &mut dyn FnMut(&Path, &mut Vec<OsString>), unlisted: &mut dyn FnMut(&Path, io::Error)) {
    let mut waiting = vec![start.to_path_buf()];
    while let Some(folder) = waiting.pop() {
        let mut folders = match folder_names(&folder) {
            Ok(folders) => folders,
            Err(error) => {
                unlisted(&folder, error);
                continue;
            }
        };
        visit(&folder, &mut folders);
        for name in folders.into_iter().rev() {
            let path = folder.join(name);
            if !fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
                waiting.push(path);
            }
        }
    }
}

/// List the names of the folders in a folder, a link to a folder included. Takes the folder.
/// Returns the names in the order the system lists them, or the error that stopped the listing.
fn folder_names(folder: &Path) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if names_a_folder(&entry) {
            names.push(entry.file_name());
        }
    }
    Ok(names)
}

/// Tell whether an entry names a folder, following a link. Takes the entry. Returns the answer, no
/// when it cannot be looked at.
fn names_a_folder(entry: &DirEntry) -> bool {
    match entry.file_type() {
        Ok(kind) if !kind.is_symlink() => kind.is_dir(),
        _ => fs::metadata(entry.path()).is_ok_and(|found| found.is_dir()),
    }
}
