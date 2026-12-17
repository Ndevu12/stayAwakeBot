//! Tells whether two paths name the same place.

use std::path::Path;

use crate::sandbox::paths::real_path;

/// Tell whether two paths name the same place: the same file when both exist, else the same path
/// once links are resolved.
pub fn same_place(first: &Path, second: &Path) -> bool {
    if let (Ok(one), Ok(other)) = (std::fs::metadata(first), std::fs::metadata(second)) {
        return same_file(&one, &other, first, second);
    }
    real_path(first) == real_path(second)
}

#[cfg(unix)]
fn same_file(one: &std::fs::Metadata, other: &std::fs::Metadata, _first: &Path, _second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    one.dev() == other.dev() && one.ino() == other.ino()
}

#[cfg(not(unix))]
fn same_file(_one: &std::fs::Metadata, _other: &std::fs::Metadata, first: &Path, second: &Path) -> bool {
    real_path(first) == real_path(second)
}
