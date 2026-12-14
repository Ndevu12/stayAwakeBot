//! Names a path by the object it reaches, giving two names for one object the same identity,
//! like main's `canonical_id`.

use std::path::{Path, PathBuf};

use super::{identity, FileId, Follow};
use crate::sandbox::paths::real_path_or_as_written;

/// What two names for the same object share.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CanonicalId {
    /// The device and inode the path reaches, a link followed.
    Entry(FileId),
    /// The path with every link that exists followed, where no inode could be read.
    Resolved(PathBuf),
}

/// Name a path by the object it reaches: its device and inode when the system gives a non-zero
/// inode, else the path resolved as `os.path.realpath` does, else the path as written. Takes the
/// path. Returns its identity, never failing: a path that cannot be resolved stays distinct.
pub fn canonical_id(path: &Path) -> CanonicalId {
    match identity(path, Follow::Links) {
        Ok(found) if found.inode != 0 => CanonicalId::Entry(found),
        _ => CanonicalId::Resolved(real_path_or_as_written(path)),
    }
}
