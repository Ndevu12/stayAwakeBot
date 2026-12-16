//! Reads the permission bits of what a path names.

use std::path::Path;

/// Read the permission bits of what a path names, following a link there.
#[cfg(unix)]
pub fn permission_bits(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|found| found.permissions().mode() & 0o7777)
}

/// Read the permission bits of what a path names, following a link there: read-only or not.
#[cfg(not(unix))]
pub fn permission_bits(path: &Path) -> Option<u32> {
    std::fs::metadata(path).ok().map(|found| if found.permissions().readonly() { 0o444 } else { 0o666 })
}
