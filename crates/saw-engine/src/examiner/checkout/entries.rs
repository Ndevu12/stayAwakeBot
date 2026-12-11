//! Lists what a folder holds without following a link, for the rollback folder's readings.

use std::fs;
use std::path::{Path, PathBuf};

/// One entry found under a folder.
pub(super) struct Entry {
    /// Its path, relative to the folder listed.
    pub relative: PathBuf,
    /// Whether it is a folder that is not a link.
    pub is_folder: bool,
}

/// List every entry under a folder, without entering a linked folder or one `enter` refuses.
/// Takes the folder and whether to enter a folder found. Returns the entries, every folder's before
/// what it holds, skipping what could not be listed.
pub(super) fn entries_under(folder: &Path, enter: &dyn Fn(&Path) -> bool) -> Vec<Entry> {
    let mut found = Vec::new();
    list(folder, Path::new(""), enter, &mut found);
    found
}

fn list(folder: &Path, relative: &Path, enter: &dyn Fn(&Path) -> bool, found: &mut Vec<Entry>) {
    let Ok(listing) = fs::read_dir(folder.join(relative)) else { return };
    for entry in listing.flatten() {
        let here = relative.join(entry.file_name());
        let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        found.push(Entry { relative: here.clone(), is_folder });
        if is_folder && enter(&folder.join(&here)) {
            list(folder, &here, enter, found);
        }
    }
}

/// Write a relative path with forward slashes. Takes the path. Returns the text.
pub(super) fn posix_text(relative: &Path) -> String {
    relative.components().map(|part| part.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}
