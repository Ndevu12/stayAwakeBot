//! Turns the bytes a program printed for a path into a path, and a path into its last name.

use std::path::{Path, PathBuf};

/// Build the path some bytes name, none where the system names paths by UTF-8 text alone.
pub fn path_of_bytes(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec()).ok().map(PathBuf::from)
    }
}

/// Build the path some bytes name, each byte past UTF-8 written U+FFFD where the system names paths
/// by text.
#[cfg(unix)]
pub fn path_of_bytes_lossy(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

/// Build the path some bytes name, each byte past UTF-8 written U+FFFD where the system names paths
/// by text.
#[cfg(not(unix))]
pub fn path_of_bytes_lossy(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Name a path's last part as text, each byte past UTF-8 written U+FFFD, empty for a path with none.
pub fn file_name_lossy(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}
