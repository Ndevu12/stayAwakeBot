//! Reads a path as the text Python holds for it, and writes such text back as a path. Unix only:
//! how Python holds a path on Windows, and the path rules that go with it, are not ported yet.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Read a path as the text Python holds for it. Takes the path. Returns its text: its bytes decoded
/// as UTF-8, with each other byte escaped as a lone surrogate.
pub fn path_text(path: &Path) -> SurrogateText {
    decoded(path.as_os_str().as_bytes())
}

/// Write text Python holds for a path back as that path. Takes the text. Returns the path, or None
/// when the text holds a lone surrogate Python cannot name a file by.
pub fn path_of_text(text: &SurrogateText) -> Option<PathBuf> {
    encoded(text).map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
}
