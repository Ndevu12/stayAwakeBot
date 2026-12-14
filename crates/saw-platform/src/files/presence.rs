//! Answers whether a path is there, what it is, and whether it can be read, without opening anything
//! that is not a folder or a regular file.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::sandbox::paths::real_path;

/// What a look at a path found, as main's `pathsafe.grade` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    /// A folder that can be listed, or a regular file that can be opened.
    Readable,
    /// Nothing is there.
    Absent,
    /// Something is there that could not be read, or that is neither a folder nor a regular file.
    Unverified,
}

/// Look at a path, following a link at its name. Takes the path. Returns what was found.
pub fn grade(path: &Path) -> Grade {
    let found = match fs::metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Grade::Absent,
        Err(_) => return Grade::Unverified,
    };
    let readable = if found.is_dir() {
        fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none_or(|first| first.is_ok()))
    } else if found.is_file() {
        fs::File::open(path).is_ok()
    } else {
        false
    };
    if readable { Grade::Readable } else { Grade::Unverified }
}

/// The identity two names for one object share, as main's `pathsafe.canonical_id` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CanonicalId {
    /// The device and a non-zero file number of what the path names.
    Entry(u64, u64),
    /// The path with every link that exists followed.
    Resolved(PathBuf),
}

/// Name the object a path leads to. Takes the path. Returns its device and file number when the
/// system gives a real one, else the path resolved.
pub fn canonical_id(path: &Path) -> CanonicalId {
    match super::identity(path, super::Follow::Links) {
        Ok(found) if found.inode != 0 => CanonicalId::Entry(found.device, found.inode),
        _ => CanonicalId::Resolved(real_path(path)),
    }
}

/// Tell whether something is at a path, following a link at its name. Takes the path. Returns the
/// answer, or why it could not be told.
pub fn exists(path: &Path) -> io::Result<bool> {
    present(fs::metadata(path)).map(|found| found.is_some())
}

/// Tell whether a path leads to a folder. Takes the path. Returns the answer, or why it could not
/// be told.
pub fn is_folder(path: &Path) -> io::Result<bool> {
    present(fs::metadata(path)).map(|found| found.is_some_and(|found| found.is_dir()))
}

/// Tell whether a path leads to a regular file. Takes the path. Returns the answer, or why it could
/// not be told.
pub fn is_regular_file(path: &Path) -> io::Result<bool> {
    present(fs::metadata(path)).map(|found| found.is_some_and(|found| found.is_file()))
}

/// Tell whether anything, a link included, is at a path's own name. Takes the path. Returns the
/// answer, or why it could not be told.
pub fn entry_exists(path: &Path) -> io::Result<bool> {
    present(fs::symlink_metadata(path)).map(|found| found.is_some())
}

/// List the names in a folder, in the order the system gives them. Takes the folder. Returns the
/// names, or why the folder could not be listed.
pub fn names_in(folder: &Path) -> io::Result<Vec<OsString>> {
    fs::read_dir(folder)?.map(|entry| entry.map(|entry| entry.file_name())).collect()
}

/// List the folders in a folder, links to folders included, in the order the system gives them.
/// Takes the folder. Returns them, and none when it cannot be listed.
pub fn folders_in(folder: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    entries.filter_map(Result::ok).map(|entry| entry.path()).filter(|path| path.is_dir()).collect()
}

/// Read a file name as Python's text. Takes the name. Returns the text, with lone surrogates kept.
pub fn name_text(name: &OsStr) -> SurrogateText {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        saw_utils::encodings::surrogate_escape::decoded(name.as_bytes())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        wide_text(&name.encode_wide().collect::<Vec<u16>>())
    }
}

/// Read UTF-16 units as Python's text. Takes the units. Returns the text, with lone surrogates kept.
pub fn wide_text(units: &[u16]) -> SurrogateText {
    let points = char::decode_utf16(units.iter().copied()).map(|unit| unit.map_or_else(|lone| u32::from(lone.unpaired_surrogate()), u32::from)).collect();
    SurrogateText::from_code_points(points)
}

fn present(found: io::Result<fs::Metadata>) -> io::Result<Option<fs::Metadata>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(None),
        Err(error) => Err(error),
    }
}
