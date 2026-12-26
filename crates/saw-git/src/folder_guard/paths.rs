//! Reads paths with `~` expanded, joined and normalized, and resolved by the file system. Only
//! regular files are read.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{is_separator, Component, Path, PathBuf};

use saw_platform::files::{identity, path_of_bytes_lossy, Follow};

use super::Environment;

/// Expand a leading `~` to the home folder, leaving the text unchanged when no home folder is found.
pub fn expand_user(value: &str, environ: &Environment) -> String {
    let home = home_folder(environ);
    let names_home = value.strip_prefix('~').is_some_and(|rest| rest.is_empty() || rest.starts_with(is_separator));
    match home.filter(|_| names_home) {
        Some(home) if value == "~" => home,
        Some(home) => format!("{}{}", home.trim_end_matches(is_separator), &value[1..]),
        None => value.to_string(),
    }
}

/// Collapse `.`, `..` and repeated separators in a path without reading the file system.
pub fn normalize(path: &Path) -> PathBuf {
    let mut parts: Vec<Component> = Vec::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) => {}
                _ => parts.push(part),
            },
            other => parts.push(other),
        }
    }
    let joined: PathBuf = parts.iter().collect();
    if joined.as_os_str().is_empty() { PathBuf::from(".") } else { joined }
}

/// Keep the bytes git gives for a path or a setting's value.
pub fn as_written(bytes: &[u8]) -> OsString {
    path_of_bytes_lossy(bytes).into_os_string()
}

/// Expand a leading `~` in a path git reads from a setting or a pointer file.
pub fn expanded(value: &OsStr, environ: &Environment) -> PathBuf {
    let Some(text) = value.to_str() else {
        let mut parts = Path::new(value).components();
        let named = parts.next().filter(|first| first.as_os_str() == "~").and_then(|_| home_folder(environ));
        return named.map_or_else(|| PathBuf::from(value), |home| Path::new(&home).join(parts.as_path()));
    };
    PathBuf::from(expand_user(text, environ))
}

/// Resolve a path git reads from configuration against the directory it is relative to, `~`
/// expanded.
pub fn resolve(base: &Path, value: &OsStr, environ: &Environment) -> PathBuf {
    let expanded = expanded(value, environ);
    normalize(&if expanded.is_absolute() { expanded } else { base.join(expanded) })
}

/// Resolve every link in a path the file system can, keeping what does not exist as written.
pub fn real_path(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    if let Ok(found) = fs::canonicalize(&absolute) {
        return found;
    }
    let absolute = normalize(&absolute);
    match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) if parent != absolute => real_path(parent).join(name),
        _ => absolute,
    }
}

/// Whether a path exists, a link counting whether or not what it names does.
pub fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Whether a path is a regular file, links followed.
pub fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).map(|found| found.is_file()).unwrap_or(false)
}

/// Whether a path is a link.
pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).map(|found| found.file_type().is_symlink()).unwrap_or(false)
}

/// The path a pointer file such as `commondir` holds, None for a file absent, empty, not regular or unreadable.
pub fn read_pointer(path: &Path) -> Option<OsString> {
    if !is_regular_file(path) {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let named = bytes.trim_ascii();
    (!named.is_empty()).then(|| as_written(named))
}

/// What names the same file for every spelling of a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Identity {
    /// The device and file number of a file that exists: its inode, or its file index on Windows.
    File(u64, u64),
    /// The real path of one that does not.
    Path(PathBuf),
}

/// Name the file or directory a path reaches.
pub fn file_identity(path: &Path) -> Identity {
    match identity(path, Follow::Links) {
        Ok(found) => Identity::File(found.device, found.inode),
        Err(_) => Identity::Path(real_path(path)),
    }
}

/// The name of the kind of error the file system gave, as saw's Python names it.
pub fn error_name(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "PermissionError",
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::NotADirectory => "NotADirectoryError",
        _ => "OSError",
    }
}

/// Name the home folder `~` stands for in an environment.
#[cfg(not(windows))]
pub fn home_folder(environ: &Environment) -> Option<String> {
    environ.get("HOME").cloned()
}

/// Name the home folder `~` stands for in an environment.
#[cfg(windows)]
pub fn home_folder(environ: &Environment) -> Option<String> {
    if let Some(profile) = environ.get("USERPROFILE") {
        return Some(profile.clone());
    }
    let path = environ.get("HOMEPATH")?;
    Some(format!("{}{path}", environ.get("HOMEDRIVE").map(String::as_str).unwrap_or("")))
}

/// Tell whether the user saw runs as owns a file.
#[cfg(unix)]
pub fn belongs_to_this_user(_path: &Path, found: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    found.uid() == fs::metadata("/proc/self").map(|own| own.uid()).unwrap_or_else(|_| saw_platform::account::user_id())
}

/// Tell whether the user saw runs as owns a file.
#[cfg(windows)]
pub fn belongs_to_this_user(path: &Path, _found: &fs::Metadata) -> bool {
    use saw_platform::windows_security::{belongs_to_this_account, owner_sid};
    belongs_to_this_account(owner_sid(path).as_deref())
}
