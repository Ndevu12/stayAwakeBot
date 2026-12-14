//! Writes, resolves and names the paths a reading of a repository's settings meets, as main writes
//! and resolves them.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use saw_platform::files::python_paths::{self, joined};
use saw_platform::files::{self, Follow, path_text};
use saw_platform::sandbox::paths::{expand_user_path, real_path, tidy};

/// Normalise a path as `os.path.normpath` does. Takes the path. Returns it, every byte kept.
pub fn normpath(path: &Path) -> PathBuf {
    python_paths::normpath(path)
}

/// Expand a leading `~` or `~user` as `os.path.expanduser` does. Takes the value and the home
/// folder a bare `~` names, or none. Returns the expanded path, or the value itself for a home not
/// found.
pub fn expanded_user(value: &Path, home: Option<&Path>) -> PathBuf {
    let text = path_text(value);
    let bare = text.view().is("~") || text.view().starts_with("~/");
    match home {
        None if bare => value.to_path_buf(),
        _ => expand_user_path(value, home.unwrap_or(Path::new("/"))),
    }
}

/// Resolve a path git reads from configuration. Takes the folder it is relative to, the value and
/// the home folder. Returns the path, `~` expanded and normalised, every byte of each kept.
pub fn resolve(base: &Path, value: &Path, home: Option<&Path>) -> PathBuf {
    tidy(normpath(&joined(base, &expanded_user(value, home))))
}

/// Find the file the system opens for a path from configuration, if it differs from the one
/// `resolve` names. Takes the folder it is relative to, the value and the home folder. Returns
/// that file, or None for the same file or for a path that opens nothing.
pub fn opened_instead(base: &Path, value: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let joined = joined(base, &expanded_user(value, home));
    std::fs::canonicalize(&joined).ok()?;
    let opened = real_path(&joined);
    let as_written = real_path(&normpath(&joined));
    (opened.as_os_str() != as_written.as_os_str()).then(|| tidy(opened))
}

/// Give a path's parent as Python's `Path.parent` does. Takes the path. Returns the parent, the
/// path itself at its root and `.` for a single relative part.
pub fn parent(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => PathBuf::from("."),
        Some(parent) => parent.to_path_buf(),
        None => path.to_path_buf(),
    }
}

/// Read the text of a regular file: UTF-8 with each bad sequence replaced and each line ending
/// turned into `\n`. Takes the path. Returns the text, or None for a path that is no regular file
/// or cannot be read.
pub fn read_regular_text(path: &Path) -> Option<String> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n").replace('\r', "\n"))
}

/// The file or folder a path reaches, the same for every spelling of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Identity {
    /// Its device and inode.
    Node(u64, u64),
    /// Its real path, for a path that reaches nothing.
    Real(PathBuf),
}

/// Name the file or folder a path reaches. Takes the path. Returns its identity.
pub fn file_identity(path: &Path) -> Identity {
    match files::identity(path, Follow::Links) {
        Ok(found) => Identity::Node(found.device, found.inode),
        Err(_) => Identity::Real(real_path(path)),
    }
}

/// Name the Python exception for an error. Takes the error. Returns the exception's name.
pub fn exception_name(error: &io::Error) -> &'static str {
    match error.kind() {
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::NotADirectory => "NotADirectoryError",
        ErrorKind::IsADirectory => "IsADirectoryError",
        ErrorKind::AlreadyExists => "FileExistsError",
        ErrorKind::Interrupted => "InterruptedError",
        ErrorKind::TimedOut => "TimeoutError",
        ErrorKind::WouldBlock => "BlockingIOError",
        _ => "OSError",
    }
}

/// Write a path into a message, each byte that is not UTF-8 written as U+FFFD. Takes the path.
/// Returns the text.
pub fn shown(path: &Path) -> String {
    path_text(path).with_surrogates_replaced()
}
