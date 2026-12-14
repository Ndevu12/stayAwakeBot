//! Reads the copies held under the rollback folder.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, read_regular};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::super::entries::{entries_under, posix_text};
use super::super::{ROLLBACK_FOLDER, ROLLBACK_NAME, SAW_FOLDER};

const LARGEST_COPY: u64 = 64 * 1024 * 1024;

/// One file or link held under the rollback folder.
pub(super) struct Held {
    /// Its path relative to the repository, with forward slashes, as main holds it.
    pub path: SurrogateText,
    /// Its path relative to the repository, byte for byte.
    pub exact: PathBuf,
    /// What git would store for it.
    pub data: Vec<u8>,
}

/// Read every file and link under the rollback folder, outside any repository within it. Takes the
/// repository. Returns them, none for a rollback folder named differently or reached through a
/// link.
pub(super) fn held(root: &Path) -> Vec<Held> {
    let saw_folder = root.join(SAW_FOLDER);
    let folder = root.join(ROLLBACK_FOLDER);
    if !named_exactly(root, SAW_FOLDER)
        || !named_exactly(&saw_folder, ROLLBACK_NAME)
        || saw_folder.is_symlink()
        || folder.is_symlink()
        || !folder.is_dir()
        || exists(&saw_folder.join(".git"))
        || exists(&folder.join(".git"))
    {
        return Vec::new();
    }
    let outside_a_repository = |path: &Path| !exists(&path.join(".git"));
    entries_under(&folder, &outside_a_repository)
        .into_iter()
        .filter(|entry| !entry.is_folder)
        .filter(|entry| {
            let path = folder.join(&entry.relative);
            !(path.is_dir() && !outside_a_repository(&path))
        })
        .filter_map(|entry| {
            let exact = Path::new(ROLLBACK_FOLDER).join(&entry.relative);
            let data = on_disk(&root.join(&exact))?;
            Some(Held { path: posix_text(&exact), exact, data })
        })
        .collect()
}

/// Read what git would store for a path. Takes the path. Returns a link's target or a file's bytes,
/// or None when it is neither or cannot be read.
pub(super) fn on_disk(path: &Path) -> Option<Vec<u8>> {
    if path.is_symlink() {
        return fs::read_link(path).ok().map(|target| target.into_os_string().into_encoded_bytes());
    }
    read_regular(path, LARGEST_COPY, Follow::NoLinks, None).ok()
}

/// Tell whether a folder holds an entry by exactly this name. Takes the folder and the name.
/// Returns the answer, false when the folder cannot be listed.
fn named_exactly(folder: &Path, name: &str) -> bool {
    fs::read_dir(folder).is_ok_and(|listing| listing.flatten().any(|entry| entry.file_name() == name))
}

/// Tell whether anything, a broken link included, is at a path. Takes the path. Returns the answer.
pub(super) fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
