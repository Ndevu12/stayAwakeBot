//! Orders folder entries by their names as main's Python sorts them: by code point over the name's
//! text, each byte that is not UTF-8 held in a lone surrogate.

use std::ffi::OsStr;
use std::path::Path;

use saw_utils::windows_paths::lowered;

/// Give a name's text as Python holds it. Takes the name. Returns its code points.
#[cfg(unix)]
pub fn name_points(name: &OsStr) -> Vec<u32> {
    saw_platform::files::path_text(Path::new(name)).code_points()
}

/// Give a name's text as Python holds it, a lone surrogate kept. Takes the name. Returns its code
/// points.
#[cfg(windows)]
pub fn name_points(name: &OsStr) -> Vec<u32> {
    use std::os::windows::ffi::OsStrExt;
    char::decode_utf16(name.encode_wide()).map(|unit| unit.map_or_else(|lone| u32::from(lone.unpaired_surrogate()), u32::from)).collect()
}

/// Give a name's text. Takes the name. Returns its code points.
#[cfg(not(any(unix, windows)))]
pub fn name_points(name: &OsStr) -> Vec<u32> {
    name.to_string_lossy().chars().map(u32::from).collect()
}

/// Give the key Python's `sorted` orders names by, as text. Takes the name. Returns the key.
pub fn text_order(name: &OsStr) -> Vec<u32> {
    name_points(name)
}

/// Give the key Python's `sorted` orders sibling paths by: the name's text, lowered on Windows.
/// Takes the path. Returns the key.
pub fn path_order(path: &Path) -> Vec<u32> {
    let points = path.file_name().map(name_points).unwrap_or_default();
    if cfg!(windows) { lowered(&points) } else { points }
}
