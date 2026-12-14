//! Answers what a scan asks about files outside the folder it reads: where a path leads, whether it
//! is a regular file, its size, its text, who may write to it and whether this account may.

use std::fs;
use std::path::{Path, PathBuf};

use super::{Follow, read_regular, user_may_write};
use crate::sandbox::paths::{expand_user, real_path};

/// What a scan may ask of the disk about any path.
pub trait Disk {
    /// Resolve a path as Python's `os.path.realpath` does without `strict`. Takes the path. Returns
    /// it.
    fn real_path(&self, path: &str) -> String;

    /// Expand a leading `~` or `~user` as Python's `os.path.expanduser` does. Takes the path.
    /// Returns it.
    fn expand_user(&self, path: &str) -> String;

    /// Return the home folder as Python's `Path.home()` finds it. Returns it.
    fn home(&self) -> String;

    /// Return the size of what a path names, following links. Takes the path. Returns it, or None
    /// when it cannot be looked at.
    fn size(&self, path: &str) -> Option<u64>;

    /// Tell whether a path names a regular file, following links. Takes the path. Returns the
    /// answer, false when it cannot be looked at.
    fn is_regular_file(&self, path: &str) -> bool;

    /// Read a regular file as UTF-8 text, each bad byte sequence replaced and every line ending
    /// turned into a line feed. Takes the path. Returns the text, or None for anything other than a
    /// readable regular file.
    fn read_regular_text(&self, path: &str) -> Option<String>;

    /// Tell whether anyone may write to what a path names, following links. Takes the path. Returns
    /// the answer, false when it cannot be looked at.
    fn others_may_write(&self, path: &str) -> bool;

    /// Tell whether the account running saw may write at a path, like `os.access(path, os.W_OK)`.
    /// Takes the path. Returns the answer, false if the question cannot be asked.
    fn user_may_write(&self, path: &str) -> bool;
}

/// The disk of this computer, with the home folder a scan was given.
pub struct LocalDisk {
    home: PathBuf,
}

impl LocalDisk {
    /// Build the disk. Takes the home folder. Returns the disk.
    pub fn new(home: PathBuf) -> LocalDisk {
        LocalDisk { home }
    }
}

impl Disk for LocalDisk {
    fn real_path(&self, path: &str) -> String {
        real_path(Path::new(path)).to_string_lossy().into_owned()
    }

    fn expand_user(&self, path: &str) -> String {
        expand_user(path, &self.home).to_string_lossy().into_owned()
    }

    fn home(&self) -> String {
        self.expand_user("~")
    }

    fn size(&self, path: &str) -> Option<u64> {
        fs::metadata(path).ok().map(|found| found.len())
    }

    fn is_regular_file(&self, path: &str) -> bool {
        fs::metadata(path).is_ok_and(|found| found.is_file())
    }

    fn read_regular_text(&self, path: &str) -> Option<String> {
        if !self.is_regular_file(path) {
            return None;
        }
        let bytes = read_regular(Path::new(path), u64::MAX, Follow::Links, None).ok()?;
        Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n").replace('\r', "\n"))
    }

    fn others_may_write(&self, path: &str) -> bool {
        others_may_write(path)
    }

    fn user_may_write(&self, path: &str) -> bool {
        user_may_write(Path::new(path))
    }
}

#[cfg(unix)]
fn others_may_write(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|found| found.permissions().mode() & 0o002 != 0)
}

#[cfg(not(unix))]
fn others_may_write(_path: &str) -> bool {
    false
}
