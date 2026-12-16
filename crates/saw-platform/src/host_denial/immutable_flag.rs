//! Sets and clears the immutable flag on a folder, and reads it back: `chattr` on Linux, `chflags`
//! on macOS, an access rule on Windows.

use std::fs;
use std::path::Path;

use crate::programs::RunInvocation;

/// Set the immutable flag on a folder itself, never a link. True when it reads back set.
pub fn set_immutable(path: &Path) -> bool {
    set_immutable_with(path, &crate::programs::run)
}

/// Take the immutable flag off a folder itself, never a link. True when it reads back clear.
pub fn clear_immutable(path: &Path) -> bool {
    clear_immutable_with(path, &crate::programs::run)
}

/// Set the immutable flag on a folder, running `chattr` and `lsattr` on Linux through the given runner.
pub fn set_immutable_with(path: &Path, run: &RunInvocation<'_>) -> bool {
    change(path, true, run)
}

/// Take the immutable flag off a folder, running `chattr` and `lsattr` on Linux through the given runner.
pub fn clear_immutable_with(path: &Path, run: &RunInvocation<'_>) -> bool {
    change(path, false, run)
}

fn change(path: &Path, set: bool, run: &RunInvocation<'_>) -> bool {
    let Ok(found) = fs::symlink_metadata(path) else { return false };
    if found.file_type().is_symlink() || !found.is_dir() {
        return false;
    }
    platform_change(path, &found, set, run)
}

#[cfg(target_os = "linux")]
fn platform_change(path: &Path, _found: &fs::Metadata, set: bool, run: &RunInvocation<'_>) -> bool {
    let Some(invocation) = super::attr_command("chattr", if set { "+i" } else { "-i" }, path) else { return false };
    matches!(run(&invocation), Ok(done) if done.code == Some(0)) && super::immutable_with(path, run) == set
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn platform_change(path: &Path, found: &fs::Metadata, set: bool, run: &RunInvocation<'_>) -> bool {
    use std::os::macos::fs::MetadataExt;
    use std::os::unix::ffi::OsStrExt;
    let flags = if set { found.st_flags() | super::USER_IMMUTABLE } else { found.st_flags() & !super::USER_IMMUTABLE };
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: `name` is a NUL-terminated copy that lives across the call.
    let changed = unsafe { libc::lchflags(name.as_ptr(), flags) } == 0;
    changed && super::immutable_with(path, run) == set
}

#[cfg(windows)]
fn platform_change(path: &Path, _found: &fs::Metadata, set: bool, _run: &RunInvocation<'_>) -> bool {
    use crate::windows_security::{allow_writes, current_sid, deny_writes};
    let runner = crate::programs::SystemRunner { timeout: std::time::Duration::from_secs(20) };
    let Some(sid) = current_sid() else { return false };
    if set { deny_writes(path, &sid, &runner, None) } else { allow_writes(path, &sid, &runner, None) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_change(_path: &Path, _found: &fs::Metadata, _set: bool, _run: &RunInvocation<'_>) -> bool {
    false
}
