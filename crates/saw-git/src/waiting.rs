//! Tells whether git would wait on a repository's configuration.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Git;
use crate::exec_surface::config::{MAX_INCLUDE_DEPTH, list_config_file};
use crate::git_dir_pointers::{common_dir_as_git_reads, gitfile_target_as_git_reads};

pub const MAX_WAIT_FILES: usize = 256;

/// Tell whether every git command in a repository would wait on its configuration, or on the
/// `HEAD` or `commondir` of its git directory. Takes the git handle and the repository. Returns the
/// answer, false when it cannot be said.
pub fn config_waits(git: &Git, start: &Path) -> bool {
    let Some(git_dir) = plain_git_dir(start) else { return false };
    match read_as_git_reads(&git_dir) {
        GitDirectoryReading::Waits => true,
        GitDirectoryReading::NotOne => false,
        GitDirectoryReading::Common(common) => {
            let mut budget = MAX_WAIT_FILES;
            owned_by_this_user(&git_dir) && waits_on(git, &common.join("config"), &mut HashSet::new(), &mut budget, 0) == Some(true)
        }
    }
}

fn plain_git_dir(start: &Path) -> Option<PathBuf> {
    let top = fs::canonicalize(start).ok()?;
    let dot_git = top.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(found) if found.is_dir() => Some(dot_git),
        Ok(_) => gitfile_target_as_git_reads(&dot_git),
        Err(_) => Some(top),
    }
}

/// What git finds when it reads a folder for a git directory.
enum GitDirectoryReading {
    /// A git directory, and the common directory it shares.
    Common(PathBuf),
    /// git opening `HEAD` or `commondir` waits for a writer.
    Waits,
    /// No git directory.
    NotOne,
}

/// Read a folder in the order git 2.56.1's `is_git_directory` reads it (git/git tag v2.56.1, commit
/// 766ce5124ba6, `setup.c` 413-451), deciding from file metadata alone, with no file opened.
/// `validate_headref` (350-400) looks at `HEAD` with `lstat` and opens anything but a link (373):
/// opening a pipe waits for a writer. The `commondir` reader opens anything `lstat` finds, a link
/// followed (328-329, `strbuf.c` `strbuf_read_file` 776-794). git's discovery reads a git directory
/// this way before it checks the folder's owner (1641 before 1677, 1700 before 1705). Takes the
/// folder. Returns what git finds.
fn read_as_git_reads(path: &Path) -> GitDirectoryReading {
    let head = path.join("HEAD");
    if is_pipe_at_name(&head) {
        return GitDirectoryReading::Waits;
    }
    if !valid_head(&head) {
        return GitDirectoryReading::NotOne;
    }
    if is_pipe(&path.join("commondir")) {
        return GitDirectoryReading::Waits;
    }
    match common_dir_as_git_reads(path) {
        Some(common) if common.join("objects").is_dir() && common.join("refs").is_dir() => GitDirectoryReading::Common(common),
        _ => GitDirectoryReading::NotOne,
    }
}

#[cfg(unix)]
fn owned_by_this_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).is_ok_and(|found| found.uid() == saw_platform::account::user_id())
}

#[cfg(not(unix))]
fn owned_by_this_user(_path: &Path) -> bool {
    false
}

fn regular_text(path: &Path) -> Option<String> {
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    fs::read(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Tell whether a path is a git directory: a `HEAD` git accepts, and `objects` and `refs` folders
/// in the common directory its `commondir` names. Takes the path. Returns the answer, false for a
/// folder git waits on.
pub fn is_git_directory(path: &Path) -> bool {
    matches!(read_as_git_reads(path), GitDirectoryReading::Common(_))
}

fn valid_head(head: &Path) -> bool {
    if fs::symlink_metadata(head).is_ok_and(|found| found.file_type().is_symlink()) {
        return fs::read_link(head).is_ok_and(|target| target.as_os_str().as_encoded_bytes().starts_with(b"refs/"));
    }
    let Some(text) = regular_text(head) else { return false };
    if let Some(named) = text.strip_prefix("ref:") {
        return named.trim_start().starts_with("refs/");
    }
    let word = text.split_whitespace().next().unwrap_or("");
    matches!(word.len(), 40 | 64) && word.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(unix)]
fn is_pipe(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path).is_ok_and(|found| found.file_type().is_fifo())
}

#[cfg(not(unix))]
fn is_pipe(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn is_pipe_at_name(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_fifo())
}

#[cfg(not(unix))]
fn is_pipe_at_name(_path: &Path) -> bool {
    false
}

fn waits_on(git: &Git, path: &Path, examined: &mut HashSet<PathBuf>, budget: &mut usize, depth: usize) -> Option<bool> {
    if depth > MAX_INCLUDE_DEPTH {
        return None;
    }
    if is_pipe(path) {
        return Some(true);
    }
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if examined.contains(&key) {
        return Some(false);
    }
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    examined.insert(key);
    let Ok(pairs) = list_config_file(git, path) else { return Some(false) };
    let mut unsure = false;
    for (name, value) in pairs {
        let Some(value) = value.filter(|v| !v.is_empty()) else { continue };
        if !name.eq_ignore_ascii_case("include.path") {
            continue;
        }
        let Some(target) = include_target(path, &value) else {
            unsure = true;
            continue;
        };
        match waits_on(git, &target, examined, budget, depth + 1) {
            Some(true) => return Some(true),
            None => unsure = true,
            Some(false) => {}
        }
    }
    if unsure { None } else { Some(false) }
}

fn include_target(including: &Path, value: &str) -> Option<PathBuf> {
    if value.starts_with("%(") {
        return None;
    }
    if let Some(rest) = value.strip_prefix('~') {
        let (user, rest) = rest.split_once('/').unwrap_or((rest, ""));
        let home = if user.is_empty() { std::env::var_os("HOME").map(PathBuf::from)? } else { saw_platform::account::home_of_user(user)? };
        return Some(if rest.is_empty() { home } else { home.join(rest) });
    }
    let named = Path::new(value);
    if named.is_absolute() {
        return Some(named.to_path_buf());
    }
    Some(including.parent()?.join(named))
}
