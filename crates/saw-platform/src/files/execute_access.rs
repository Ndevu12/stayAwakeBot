//! Tells whether this account may execute what a path names.

use std::path::Path;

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
