//! Makes a run's folder on the filesystem of another folder, for work git must rename into place.

use std::io;
use std::path::{Path, PathBuf};

use super::{Area, ROOT_PREFIX, Scratch, make_unique_folder, slug};

impl Scratch {
    /// Make a folder under this run's root, or in a given folder when the root lies on another
    /// filesystem. Takes what it is for and the folder whose filesystem it must share. Returns the
    /// path.
    pub fn new_dir_on_filesystem_of(&self, purpose: &str, folder: &Path) -> io::Result<PathBuf> {
        if same_filesystem(&self.root()?, folder) {
            return self.new_dir(purpose, None);
        }
        let made = make_unique_folder(folder, &format!("{ROOT_PREFIX}{}-", slug(purpose)))?;
        self.hold(Area { path: made.clone(), purpose: purpose.to_string(), teardown: None, kept: false, lock: None });
        Ok(made)
    }
}

/// Tell whether two paths lie on one filesystem. Takes the paths. Returns the answer, false when
/// either cannot be read.
#[cfg(unix)]
fn same_filesystem(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(one), std::fs::metadata(other)) {
        (Ok(one), Ok(other)) => one.dev() == other.dev(),
        _ => false,
    }
}

/// Tell whether two paths lie on one filesystem. Takes the paths. Returns false.
#[cfg(not(unix))]
fn same_filesystem(_one: &Path, _other: &Path) -> bool {
    false
}
