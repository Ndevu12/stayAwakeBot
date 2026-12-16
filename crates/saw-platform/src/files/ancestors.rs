//! Tells whether a folder a write is made under keeps it where it was named.

use std::fs;
use std::path::Path;

/// Tell whether creating under a path stays where it was named: a folder, or a link to one that
/// belongs to the administrator, like the system's own links.
pub fn trusted_ancestor(path: &Path) -> bool {
    let Ok(found) = fs::symlink_metadata(path) else { return false };
    if found.file_type().is_symlink() {
        return owned_by_the_administrator(&found) && path.is_dir();
    }
    found.is_dir()
}

#[cfg(unix)]
fn owned_by_the_administrator(found: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    found.uid() == 0
}

/// On Windows a link passes on what it points to alone.
#[cfg(not(unix))]
fn owned_by_the_administrator(_found: &fs::Metadata) -> bool {
    true
}
