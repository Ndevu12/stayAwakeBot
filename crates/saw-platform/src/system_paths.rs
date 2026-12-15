//! The path rules Python's `os.path` and `pathlib` follow on this system: POSIX rules on Unix and
//! Windows rules on Windows, over a path's text held as code points.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
pub use saw_utils::posix_paths::{PurePosixPath as PurePath, common_path, folder_part, has_extension, is_absolute, join, normalised};
#[cfg(windows)]
pub use saw_utils::windows_paths::{PureWindowsPath as PurePath, common_path, folder_part, has_extension, is_absolute, join, normalised};

/// Make a path absolute, as `os.path.abspath` does. Takes the path and how to read the working
/// folder. Returns the path normalised and absolute, or why the working folder could not be read.
pub fn absolute<E>(path: &[u32], working_folder: impl FnOnce() -> Result<Vec<u32>, E>) -> Result<Vec<u32>, E> {
    #[cfg(windows)]
    if let Some(full) = full_path_name(path) {
        return Ok(full);
    }
    let joined = if is_absolute(path) { path.to_vec() } else { join(&working_folder()?, path) };
    Ok(normalised(&joined))
}

/// Ask Windows for a path's full name, as `ntpath.abspath` does first. Takes the path. Returns the
/// full name of the path normalised, or None where Windows refuses it.
#[cfg(windows)]
fn full_path_name(path: &[u32]) -> Option<Vec<u32>> {
    use saw_utils::encodings::surrogate_text::SurrogateText;
    let normal = crate::files::path_of_text(&SurrogateText::from_code_points(normalised(path)))?;
    std::path::absolute(normal).ok().map(|full| crate::files::path_text(&full).code_points())
}

/// Resolve a path that must exist, as `Path.resolve(strict=True)` does. Takes the path. Returns it
/// with every link followed, or why it could not be resolved.
#[cfg(unix)]
pub fn existing_real_path(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

/// Resolve a path that must exist, as `Path.resolve(strict=True)` does. Takes the path. Returns it
/// with every link followed and without the long-path prefix Python takes off, or why it could not
/// be resolved.
#[cfg(windows)]
pub fn existing_real_path(path: &Path) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    const LONG: [u16; 4] = [0x5c, 0x5c, 0x3f, 0x5c];
    const LONG_SHARE: [u16; 8] = [0x5c, 0x5c, 0x3f, 0x5c, 0x55, 0x4e, 0x43, 0x5c];
    let full = std::fs::canonicalize(path)?;
    let units: Vec<u16> = full.as_os_str().encode_wide().collect();
    if path.as_os_str().encode_wide().take(4).eq(LONG) || !units.starts_with(&LONG) {
        return Ok(full);
    }
    let short = if units.starts_with(&LONG_SHARE) { [&[0x5c, 0x5c][..], &units[8..]].concat() } else { units[4..].to_vec() };
    let short = PathBuf::from(OsString::from_wide(&short));
    Ok(if std::fs::canonicalize(&short).is_ok_and(|again| again == full) { short } else { full })
}
