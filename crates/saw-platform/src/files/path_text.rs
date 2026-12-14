//! Reads a path into the text Python holds for it, and writes such text back into a path: on Unix
//! the path's bytes, on Windows the UTF-16 the system names it by.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// Read a path as the text Python holds for it. Takes the path. Returns its text: its bytes decoded
/// as UTF-8, with each other byte escaped as a lone surrogate.
#[cfg(unix)]
pub fn path_text(path: &Path) -> SurrogateText {
    use std::os::unix::ffi::OsStrExt;
    saw_utils::encodings::surrogate_escape::decoded(path.as_os_str().as_bytes())
}

/// Write text Python holds for a path back as that path. Takes the text. Returns the path, or None
/// when the text holds a lone surrogate Python cannot name a file by.
#[cfg(unix)]
pub fn path_of_text(text: &SurrogateText) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    saw_utils::encodings::surrogate_escape::encoded(text).map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
}

/// Read a path into the text Python holds for it. Takes the path. Returns its text: its UTF-16
/// decoded, with each unpaired surrogate kept as that code point.
#[cfg(windows)]
pub fn path_text(path: &Path) -> SurrogateText {
    use std::os::windows::ffi::OsStrExt;
    let points = char::decode_utf16(path.as_os_str().encode_wide())
        .map(|unit| unit.map_or_else(|unpaired| u32::from(unpaired.unpaired_surrogate()), u32::from))
        .collect();
    SurrogateText::from_code_points(points)
}

/// Write text Python holds for a path back as that path. Takes the text. Returns the path, its code
/// points written as UTF-16 with each lone surrogate as one unit.
#[cfg(windows)]
pub fn path_of_text(text: &SurrogateText) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut units = Vec::new();
    for point in text.code_points() {
        match char::from_u32(point) {
            Some(ch) => units.extend_from_slice(ch.encode_utf16(&mut [0; 2])),
            None => units.push(point as u16),
        }
    }
    Some(PathBuf::from(OsString::from_wide(&units)))
}
