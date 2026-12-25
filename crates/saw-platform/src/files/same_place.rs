//! Tells whether two paths name the same place or the same file.

use std::path::Path;

use crate::sandbox::paths::real_path;

/// Tell whether two paths name the same place: the same file when both exist, else the same path
/// once links are resolved.
pub fn same_place(first: &Path, second: &Path) -> bool {
    if let (Ok(one), Ok(other)) = (std::fs::metadata(first), std::fs::metadata(second)) {
        return same_identity(&one, &other, first, second);
    }
    real_path(first) == real_path(second)
}

#[cfg(unix)]
fn same_identity(one: &std::fs::Metadata, other: &std::fs::Metadata, _first: &Path, _second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    one.dev() == other.dev() && one.ino() == other.ino()
}

#[cfg(not(unix))]
fn same_identity(_one: &std::fs::Metadata, _other: &std::fs::Metadata, first: &Path, second: &Path) -> bool {
    real_path(first) == real_path(second)
}

/// Tell whether two paths name one existing file, false when either cannot be looked at.
#[cfg(unix)]
pub fn same_file(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(one), std::fs::metadata(other)) {
        (Ok(one), Ok(other)) => one.dev() == other.dev() && one.ino() == other.ino(),
        _ => false,
    }
}

/// Tell whether two paths name one existing file, false when either cannot be resolved.
#[cfg(not(unix))]
pub fn same_file(one: &Path, other: &Path) -> bool {
    match (std::fs::canonicalize(one), std::fs::canonicalize(other)) {
        (Ok(one), Ok(other)) => one == other,
        _ => false,
    }
}
