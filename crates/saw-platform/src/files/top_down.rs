//! Walks a folder top-down as Python's `os.walk` does, the caller choosing the folders to enter.

use std::ffi::OsString;
use std::fs::{self, DirEntry};
use std::io;
use std::ops::ControlFlow;
use std::path::Path;

/// Walk a folder top-down without entering a linked folder: visit each folder before the folders
/// under it, in the order the system lists them. Takes the folder to start at, the visitor, given
/// each folder and the names of the folders in it to keep the ones to enter, and the receiver of
/// each folder that could not be listed, with the error.
pub fn walk_folders(start: &Path, visit: &mut dyn FnMut(&Path, &mut Vec<OsString>), unlisted: &mut dyn FnMut(&Path, io::Error)) {
    walk(start, false, &mut |folder, folders, _| {
        visit(folder, folders);
        ControlFlow::Continue(())
    }, unlisted);
}

/// Walk a folder top-down as `os.walk` does with `followlinks=True`: visit each folder before the
/// folders under it, a linked folder entered too, in the order the system lists them. Takes the
/// folder to start at, the visitor, given each folder, the names of the folders in it to keep the
/// ones to enter, and the names of everything else in it, which stops the walk by breaking, and the
/// receiver of each folder that could not be listed, with the error.
pub fn walk_tree(start: &Path, visit: &mut dyn FnMut(&Path, &mut Vec<OsString>, Vec<OsString>) -> ControlFlow<()>, unlisted: &mut dyn FnMut(&Path, io::Error)) {
    walk(start, true, visit, unlisted);
}

fn walk(start: &Path, follow_links: bool, visit: &mut dyn FnMut(&Path, &mut Vec<OsString>, Vec<OsString>) -> ControlFlow<()>, unlisted: &mut dyn FnMut(&Path, io::Error)) {
    let mut waiting = vec![start.to_path_buf()];
    while let Some(folder) = waiting.pop() {
        let (mut folders, others) = match entry_names(&folder) {
            Ok(names) => names,
            Err(error) => {
                unlisted(&folder, error);
                continue;
            }
        };
        if visit(&folder, &mut folders, others).is_break() {
            return;
        }
        for name in folders.into_iter().rev() {
            let path = folder.join(name);
            if follow_links || !fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
                waiting.push(path);
            }
        }
    }
}

/// List the names in a folder, the folders apart from the rest, a link to a folder counted among
/// the folders. Takes the folder. Returns the folder names and the other names in the order the system
/// lists them, or the error that stopped the listing.
fn entry_names(folder: &Path) -> io::Result<(Vec<OsString>, Vec<OsString>)> {
    let mut folders = Vec::new();
    let mut others = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if names_a_folder(&entry) { folders.push(entry.file_name()) } else { others.push(entry.file_name()) }
    }
    Ok((folders, others))
}

/// Tell whether an entry names a folder, following a link. Takes the entry. Returns the answer, no
/// when it cannot be looked at.
pub(super) fn names_a_folder(entry: &DirEntry) -> bool {
    match entry.file_type() {
        Ok(kind) if !kind.is_symlink() => kind.is_dir(),
        _ => fs::metadata(entry.path()).is_ok_and(|found| found.is_dir()),
    }
}
