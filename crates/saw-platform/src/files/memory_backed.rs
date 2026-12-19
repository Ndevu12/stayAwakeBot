//! Tells whether the file system holding a path keeps its files in memory.

use std::path::Path;

/// The file system types that keep their files in memory: tmpfs and ramfs.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MEMORY_FILE_SYSTEMS: [u32; 2] = [0x0102_1994, 0x8584_58f6];

/// Tell whether the file system holding a path keeps its files in memory, None when it cannot be read.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub fn is_memory_backed(path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `name` is a NUL-terminated path and `stats` is written by statfs before it is read.
    if unsafe { libc::statfs(name.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statfs returned 0 and filled `stats`.
    let stats = unsafe { stats.assume_init() };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast, clippy::cast_possible_truncation)]
    Some(MEMORY_FILE_SYSTEMS.contains(&(stats.f_type as u32)))
}

/// Tell whether the file system holding a path keeps its files in memory: never on this system.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn is_memory_backed(_path: &Path) -> Option<bool> {
    Some(false)
}
