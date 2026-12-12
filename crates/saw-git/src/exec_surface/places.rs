//! Writes, resolves and names the paths a reading of a repository's settings meets, as main's
//! Python writes and resolves them.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use saw_platform::files::{self, Follow};
use saw_platform::sandbox::paths::{expand_user, real_path};

/// Write text as Python's `Path` holds it: empty and `.` parts dropped, a leading `//` kept.
/// Takes the text. Returns the path.
pub fn python_path(text: &str) -> PathBuf {
    let root = match (text.starts_with('/'), text.starts_with("//") && !text.starts_with("///")) {
        (true, true) => "//",
        (true, false) => "/",
        _ => "",
    };
    let parts: Vec<&str> = text.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    let written = format!("{root}{}", parts.join("/"));
    PathBuf::from(if written.is_empty() { ".".to_string() } else { written })
}

/// Normalise a path's text as `os.path.normpath` does. Takes the text. Returns it.
pub fn normpath(text: &str) -> String {
    if text.is_empty() {
        return ".".into();
    }
    let slashes = match (text.starts_with('/'), text.starts_with("//") && !text.starts_with("///")) {
        (true, true) => 2,
        (true, false) => 1,
        _ => 0,
    };
    let mut kept: Vec<&str> = Vec::new();
    for part in text.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part != ".." || (slashes == 0 && kept.is_empty()) || kept.last() == Some(&"..") {
            kept.push(part);
        } else {
            kept.pop();
        }
    }
    let written = format!("{}{}", "/".repeat(slashes), kept.join("/"));
    if written.is_empty() { ".".into() } else { written }
}

/// Join a value to a folder as `os.path.join` does. Takes the folder and the value. Returns the text.
pub fn join_text(base: &Path, value: &str) -> String {
    let base = base.to_string_lossy();
    if value.starts_with('/') || base.is_empty() {
        value.to_string()
    } else if base.ends_with('/') {
        format!("{base}{value}")
    } else {
        format!("{base}/{value}")
    }
}

/// Expand a leading `~` or `~user` as `os.path.expanduser` does. Takes the text and the home folder
/// a bare `~` names, or none. Returns the expanded text, or the text itself for a home not found.
pub fn expanded_user(value: &str, home: Option<&Path>) -> String {
    let bare = value == "~" || value.starts_with("~/");
    match home {
        None if bare => value.to_string(),
        _ => expand_user(value, home.unwrap_or(Path::new("/"))).to_string_lossy().into_owned(),
    }
}

/// Resolve a path git reads from configuration. Takes the folder it is relative to, the value and
/// the home folder. Returns the path, `~` expanded and normalised.
pub fn resolve(base: &Path, value: &str, home: Option<&Path>) -> PathBuf {
    let expanded = expanded_user(value, home);
    python_path(&normpath(&join_text(base, &expanded)))
}

/// Find the file the system opens for a path from configuration, if it differs from the one
/// `resolve` names. Takes the folder it is relative to, the value and the home folder. Returns
/// that file, or None for the same file or for a path that opens nothing.
pub fn opened_instead(base: &Path, value: &str, home: Option<&Path>) -> Option<PathBuf> {
    let joined = join_text(base, &expanded_user(value, home));
    std::fs::canonicalize(&joined).ok()?;
    let opened = real_path(Path::new(&joined));
    let as_written = real_path(Path::new(&normpath(&joined)));
    (opened.as_os_str() != as_written.as_os_str()).then(|| python_path(&opened.to_string_lossy()))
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

/// Write a path the way main writes it into a message. Takes the path. Returns the text.
pub fn shown(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
