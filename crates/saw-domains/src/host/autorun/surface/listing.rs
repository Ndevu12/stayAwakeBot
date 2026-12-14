//! Lists the files of the persistence folders: each folder graded, its names recorded for the
//! baseline, and every file that could not be read named as unread.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::{grade, Grade};
use saw_platform::files::{read_regular, Follow};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::host::autorun::name_order::path_order;
use crate::host::autorun::entry::{path_key, DirectoryListing};

/// Write a path in the words an unread place is reported in. Takes the path. Returns the text.
pub fn unread_text(path: &Path) -> SurrogateText {
    path_key(path)
}

/// Read a regular file whole, following links, never opening anything else. Takes the path.
/// Returns the bytes, or None for anything other than a readable regular file.
pub fn regular_bytes(path: &Path) -> Option<Vec<u8>> {
    if !fs::metadata(path).is_ok_and(|found| found.is_file()) {
        return None;
    }
    read_regular(path, u64::MAX, Follow::Links, None).ok()
}

/// List a folder's children sorted by name. Takes the folder. Returns their paths, or None when it
/// cannot be listed.
pub fn sorted_children(folder: &Path) -> Option<Vec<PathBuf>> {
    let mut children = Vec::new();
    for child in fs::read_dir(folder).ok()? {
        children.push(child.ok()?.path());
    }
    children.sort_by_key(|child| path_order(child));
    Some(children)
}

/// List the readable regular files whose names end in one of the suffixes, case ignored, in each
/// folder, sorted within it. Takes the folders, the suffixes, the unread places to add to and the
/// listing to fill with the names each folder held. Returns the files.
pub fn files_with_suffix(folders: &[PathBuf], suffixes: &[&str], unread: &mut Vec<SurrogateText>, listing: &mut DirectoryListing) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for folder in folders {
        match grade(folder) {
            Grade::Absent => continue,
            Grade::Unverified => {
                unread.push(unread_text(folder));
                continue;
            }
            Grade::Readable => {}
        }
        let Some(children) = sorted_children(folder) else {
            unread.push(unread_text(folder));
            continue;
        };
        listing.insert(folder.clone(), children.iter().filter_map(|child| child.file_name().map(|name| name.to_os_string())).collect());
        for child in children {
            let name = child.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
            if !suffixes.iter().any(|suffix| name.ends_with(suffix)) {
                continue;
            }
            match grade(&child) {
                Grade::Unverified => unread.push(unread_text(&child)),
                Grade::Readable if fs::metadata(&child).is_ok_and(|found| found.is_file()) => found.push(child),
                _ => {}
            }
        }
    }
    found
}
