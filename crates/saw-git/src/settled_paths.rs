//! Settles a settings path into the one path every process opens: each link followed, and none
//! that leads through a path each process sees as its own.

use std::path::{Component, Path, PathBuf};

/// The most links followed while settling one path, the system's own limit.
#[cfg(unix)]
const MOST_LINKS: usize = 40;

/// Tell whether a path names something each process sees as its own: under `/proc/self`,
/// `/proc/thread-self` or `/proc/<pid>`, under `/dev/fd`, or `/dev/stdin`, `/dev/stdout` or
/// `/dev/stderr`. Takes the path. Returns the answer.
pub fn names_per_process_path(path: &Path) -> bool {
    let mut parts = path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    });
    if !path.has_root() {
        return false;
    }
    match (parts.next().as_deref(), parts.next().as_deref()) {
        (Some("proc"), Some(second)) => second == "self" || second == "thread-self" || second.bytes().all(|b| b.is_ascii_digit()),
        (Some("dev"), Some(second)) => matches!(second, "fd" | "stdin" | "stdout" | "stderr"),
        _ => false,
    }
}

/// Settle a whole path into the path every process opens, following each link along it. Takes the
/// path. Returns the settled path with any missing tail unchanged, or none for a path that is not
/// whole, leads through a per-process path, or holds a link that could not be followed.
#[cfg(unix)]
pub fn settled_path(path: &Path) -> Option<PathBuf> {
    match walk(path) {
        Walked::Settled(settled) => Some(settled),
        Walked::PerProcess(_) | Walked::Unsettled => None,
    }
}

/// Name the per-process path a whole path leads through, following each link along it the way
/// `settled_path` does. Takes the path. Returns the first per-process path met, with the rest of
/// the path after it, or none for a path that leads through none or could not be followed.
#[cfg(unix)]
pub fn per_process_path_reached(path: &Path) -> Option<PathBuf> {
    match walk(path) {
        Walked::PerProcess(reached) => Some(reached),
        Walked::Settled(_) | Walked::Unsettled => None,
    }
}

/// Where following a path's links ends.
#[cfg(unix)]
enum Walked {
    /// At the path every process opens.
    Settled(PathBuf),
    /// At a per-process path, the rest of the path after it joined on.
    PerProcess(PathBuf),
    /// Nowhere: the path is not whole, or holds a link that could not be followed.
    Unsettled,
}

#[cfg(unix)]
fn walk(path: &Path) -> Walked {
    use std::ffi::OsString;
    use std::fs;
    use std::io::ErrorKind;
    if !path.is_absolute() {
        return Walked::Unsettled;
    }
    if names_per_process_path(path) {
        return Walked::PerProcess(path.to_path_buf());
    }
    let mut pending: Vec<OsString> = Vec::new();
    push_parts(&mut pending, path);
    let mut settled = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = pending.pop() {
        if part == ".." {
            settled.pop();
            continue;
        }
        let candidate = settled.join(&part);
        if names_per_process_path(&candidate) {
            return Walked::PerProcess(with_rest(candidate, &pending));
        }
        match fs::symlink_metadata(&candidate) {
            Ok(found) if found.file_type().is_symlink() => {
                links += 1;
                let Some(target) = fs::read_link(&candidate).ok().filter(|_| links <= MOST_LINKS) else { return Walked::Unsettled };
                if names_per_process_path(&target) {
                    return Walked::PerProcess(with_rest(target, &pending));
                }
                if target.has_root() {
                    settled = PathBuf::from("/");
                }
                push_parts(&mut pending, &target);
            }
            Ok(_) => settled = candidate,
            Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => settled = candidate,
            Err(_) => return Walked::Unsettled,
        }
    }
    Walked::Settled(settled)
}

#[cfg(unix)]
fn with_rest(mut reached: PathBuf, pending: &[std::ffi::OsString]) -> PathBuf {
    reached.extend(pending.iter().rev());
    reached
}

#[cfg(unix)]
fn push_parts(pending: &mut Vec<std::ffi::OsString>, path: &Path) {
    let parts: Vec<std::ffi::OsString> = path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    pending.extend(parts.into_iter().rev());
}

/// Settle a whole path into the path every process opens. Takes the path. Returns the system's
/// resolved path when something is there, the path unchanged when nothing is, or none for a path
/// that is not whole or could not be resolved.
#[cfg(not(unix))]
pub fn settled_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    match saw_platform::files::presence::exists(path) {
        Ok(false) => Some(path.to_path_buf()),
        Ok(true) => std::fs::canonicalize(path).ok().map(|found| without_verbatim_prefix(&found)),
        Err(_) => None,
    }
}

/// Name the per-process path a whole path leads through. Takes the path. Returns none: no path on
/// this system is seen differently by each process.
#[cfg(not(unix))]
pub fn per_process_path_reached(_path: &Path) -> Option<PathBuf> {
    None
}

/// Write a resolved path in the form git takes: `\\?\C:\x` as `C:\x`, `\\?\UNC\host\x` as
/// `\\host\x`. Takes the path. Returns it.
#[cfg(not(unix))]
fn without_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => PathBuf::from(format!(r"\\{rest}")),
        None => text.strip_prefix(r"\\?\").filter(|rest| rest.as_bytes().get(1) == Some(&b':')).map_or_else(|| path.to_path_buf(), PathBuf::from),
    }
}
