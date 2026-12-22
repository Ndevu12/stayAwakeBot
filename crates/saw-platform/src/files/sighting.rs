//! Looks at the object at a path, or held open, the same way on every system: which one it is, its
//! kind and its times.

use std::fs::{File, Metadata};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::FileId;

/// The kinds of object, in the type bits of a Unix mode.
pub const FOLDER: u32 = 0o040_000;
pub const REGULAR_FILE: u32 = 0o100_000;
#[cfg(windows)]
const LINK: u32 = 0o120_000;

/// One look at an object: its identity, its kind and its times in nanoseconds after 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighting {
    pub id: FileId,
    pub kind: u32,
    /// When its record last changed. Windows gives the time it was made.
    pub changed: i128,
    pub modified: i128,
    /// When it was made, none on a system that does not tell.
    pub created: Option<i128>,
}

/// Look at what is at a path itself, never a link's target.
pub fn sighted(path: &Path) -> io::Result<Sighting> {
    #[cfg(unix)]
    return Ok(of_metadata(&std::fs::symlink_metadata(path)?));
    #[cfg(windows)]
    return sighted_open(&super::opened_to_look_at(path, super::Follow::NoLinks)?);
}

/// Look at the object an open file is.
pub fn sighted_open(file: &File) -> io::Result<Sighting> {
    #[cfg(unix)]
    return Ok(of_metadata(&file.metadata()?));
    #[cfg(windows)]
    return Ok(of_metadata(&file.metadata()?, super::id_of_file(file)?));
}

fn nanoseconds(time: SystemTime) -> i128 {
    let count = |span: std::time::Duration| i128::try_from(span.as_nanos()).unwrap_or(i128::MAX);
    time.duration_since(UNIX_EPOCH).map_or_else(|before| -count(before.duration()), count)
}

fn made(found: &Metadata) -> Option<i128> {
    if cfg!(any(target_os = "macos", windows)) { found.created().ok().map(nanoseconds) } else { None }
}

#[cfg(unix)]
fn of_metadata(found: &Metadata) -> Sighting {
    use std::os::unix::fs::MetadataExt;
    const KIND_BITS: u32 = 0o170_000;
    let time = |seconds: i64, nanoseconds: i64| i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds);
    Sighting {
        id: FileId { device: found.dev(), inode: found.ino() },
        kind: found.mode() & KIND_BITS,
        changed: time(found.ctime(), found.ctime_nsec()),
        modified: time(found.mtime(), found.mtime_nsec()),
        created: made(found),
    }
}

#[cfg(windows)]
fn of_metadata(found: &Metadata, id: FileId) -> Sighting {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let kind = if found.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        LINK
    } else if found.is_dir() {
        FOLDER
    } else {
        REGULAR_FILE
    };
    let created = made(found);
    Sighting { id, kind, changed: created.unwrap_or_default(), modified: found.modified().map(nanoseconds).unwrap_or_default(), created }
}
