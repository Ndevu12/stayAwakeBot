//! Grades whether what a path names can be read, without ever opening a FIFO, a socket or a device.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;

/// Whether what a path names is there and can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    /// A folder that lists, or a regular file that opens.
    Readable,
    /// Nothing is there.
    Absent,
    /// Something is there that could not be read, or is neither a folder nor a regular file.
    Unverified,
}

/// Grade a path, following links: a folder must list, a regular file must open, anything else is
/// unverified. Takes the path. Returns the grade.
pub fn path_state(path: &Path) -> PathState {
    let found = match fs::metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::NotFound => return PathState::Absent,
        Err(_) => return PathState::Unverified,
    };
    let readable = if found.is_dir() {
        fs::read_dir(path).is_ok_and(|mut listed| listed.next().is_none_or(|first| first.is_ok()))
    } else if found.is_file() {
        File::open(path).is_ok()
    } else {
        false
    };
    if readable { PathState::Readable } else { PathState::Unverified }
}

/// Tell whether this account may execute what a path names, as `os.access(path, os.X_OK)` does.
/// Takes the path. Returns the answer. On Windows, returns whether it exists.
#[cfg(unix)]
pub fn may_execute(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `name` is a NUL-terminated string that lives across the call.
    #[allow(unsafe_code)]
    let allowed = unsafe { libc::access(name.as_ptr(), libc::X_OK) == 0 };
    allowed
}

/// Tell whether this account may execute what a path names, as `os.access(path, os.X_OK)` does.
/// Takes the path. Returns the answer. On Windows, returns whether it exists.
#[cfg(not(unix))]
pub fn may_execute(path: &Path) -> bool {
    path.exists()
}
