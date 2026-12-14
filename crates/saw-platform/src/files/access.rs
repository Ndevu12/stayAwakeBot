//! Tells whether the account running saw may write at a path, by the system's own access check.

use std::path::Path;

/// Tell whether the account running saw may write at a path, like `os.access(path, os.W_OK)`. Takes
/// the path. Returns the answer, false if the question cannot be asked.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn user_may_write(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(text) = CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: the pointer is to a NUL-terminated local that outlives the call.
    unsafe { libc::access(text.as_ptr(), libc::W_OK) == 0 }
}

/// Tell whether the account running saw may write at a path, as `os.access(path, os.W_OK)` answers
/// on Windows: the path exists and is a folder or a file not marked read-only. Takes the path.
/// Returns the answer.
#[cfg(not(unix))]
pub fn user_may_write(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|found| found.is_dir() || !found.permissions().readonly())
}
