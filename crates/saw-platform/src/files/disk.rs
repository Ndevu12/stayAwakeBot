//! Answers what a scan asks about files outside the folder it reads: where a path leads, whether it
//! is a regular file, its size, its text, who may write to it and whether this account may.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

use super::exact_paths::normalised;
use super::{Follow, StandsIn, read_regular, user_may_write};
use crate::sandbox::paths::{expand_user_path, real_path};

/// What a scan may ask of the disk about any path.
pub trait Disk {
    /// Resolve a path as Python's `os.path.realpath` does without `strict`. Takes the path. Returns
    /// it.
    fn real_path(&self, path: &Path) -> PathBuf;

    /// Apply the `..` parts of a path as it is written, following no link.
    fn place_written(&self, path: &Path) -> PathBuf {
        normalised(path)
    }

    /// Expand a leading `~` or `~user` as Python's `os.path.expanduser` does. Takes the path.
    /// Returns it.
    fn expand_user(&self, path: &Path) -> PathBuf;

    /// Return the home folder as Python's `Path.home()` finds it. Returns it.
    fn home(&self) -> PathBuf;

    /// Return the size of what a path names, following links. Takes the path. Returns it, or None
    /// when it cannot be looked at.
    fn size(&self, path: &Path) -> Option<u64>;

    /// Tell whether a path names a regular file, following links. Takes the path. Returns the
    /// answer, false when it cannot be looked at.
    fn is_regular_file(&self, path: &Path) -> bool;

    /// Read a regular file as UTF-8 text, each bad byte sequence replaced and every line ending
    /// turned into a line feed. Takes the path. Returns the text, or None for anything other than a
    /// readable regular file.
    fn read_regular_text(&self, path: &Path) -> Option<String>;

    /// Tell whether anyone may write to what a path names, following links. Takes the path. Returns
    /// the answer, false when it cannot be looked at.
    fn others_may_write(&self, path: &Path) -> bool;

    /// Tell whether the account running saw may write at a path, like `os.access(path, os.W_OK)`.
    /// Takes the path. Returns the answer, false if the question cannot be asked.
    fn user_may_write(&self, path: &Path) -> bool;
}

/// The disk of this computer, with the home folder a scan was given.
pub struct LocalDisk {
    home: PathBuf,
    stands_in: Option<StandsIn>,
}

impl LocalDisk {
    /// Build the disk. Takes the home folder. Returns the disk.
    pub fn new(home: PathBuf) -> LocalDisk {
        LocalDisk { home, stands_in: None }
    }

    /// Follow each path as it leads with a copy of a folder at that folder's place.
    pub fn with_a_copy_in_place(self, stands_in: StandsIn) -> LocalDisk {
        LocalDisk { stands_in: Some(stands_in), ..self }
    }

    fn place<'p>(&self, path: &'p Path) -> Cow<'p, Path> {
        match &self.stands_in {
            Some(stands_in) => Cow::Owned(stands_in.real_path(path)),
            None => Cow::Borrowed(path),
        }
    }
}

impl Disk for LocalDisk {
    fn real_path(&self, path: &Path) -> PathBuf {
        self.stands_in.as_ref().map_or_else(|| real_path(path), |stands_in| stands_in.real_path(path))
    }

    fn place_written(&self, path: &Path) -> PathBuf {
        self.stands_in.as_ref().map_or_else(|| normalised(path), |stands_in| stands_in.place_written(path))
    }

    fn expand_user(&self, path: &Path) -> PathBuf {
        expand_user_path(path, &self.home)
    }

    fn home(&self) -> PathBuf {
        self.expand_user(Path::new("~"))
    }

    fn size(&self, path: &Path) -> Option<u64> {
        fs::metadata(self.place(path)).ok().map(|found| found.len())
    }

    fn is_regular_file(&self, path: &Path) -> bool {
        fs::metadata(self.place(path)).is_ok_and(|found| found.is_file())
    }

    fn read_regular_text(&self, path: &Path) -> Option<String> {
        if !self.is_regular_file(path) {
            return None;
        }
        let bytes = read_regular(&self.place(path), u64::MAX, Follow::Links, None).ok()?;
        Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n").replace('\r', "\n"))
    }

    fn others_may_write(&self, path: &Path) -> bool {
        others_may_write(&self.place(path))
    }

    fn user_may_write(&self, path: &Path) -> bool {
        user_may_write(&self.place(path))
    }
}

#[cfg(unix)]
fn others_may_write(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|found| found.permissions().mode() & 0o002 != 0)
}

#[cfg(not(unix))]
fn others_may_write(_path: &Path) -> bool {
    false
}
