//! Whether saw runs with the administrator's rights, and whether a denial needs them.

use std::fs;
use std::io;
use std::path::Path;

/// Tell whether this process is the machine's administrator.
pub fn privileged() -> bool {
    #[cfg(unix)]
    return crate::account::effective_user_id() == 0;
    #[cfg(not(unix))]
    return crate::windows_security::administrator();
}

/// Tell whether only the administrator can set the immutable flag: on Linux, and not on macOS,
/// where a folder's owner can.
pub fn lock_needs_privilege() -> bool {
    cfg!(target_os = "linux")
}

/// Tell whether a denial could be made at a path without the administrator, asked of the nearest
/// part of it that exists, the folder the denial is made in.
pub fn can_write_into(path: &Path) -> bool {
    for candidate in path.ancestors() {
        let candidate = if candidate.as_os_str().is_empty() { Path::new(".") } else { candidate };
        match fs::symlink_metadata(candidate) {
            Ok(_) => return crate::files::user_may_write(candidate),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    false
}
