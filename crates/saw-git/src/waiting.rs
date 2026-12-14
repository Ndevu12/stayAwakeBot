//! Tells whether git would wait on a repository's configuration.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Git;
use crate::exec_surface::config::{MAX_INCLUDE_DEPTH, list_config_file};
use crate::git_dir_pointers::{common_dir_as_git_reads, gitfile_target_as_git_reads};
use saw_platform::files::{Follow, head_and_tail};

pub const MAX_WAIT_FILES: usize = 256;

/// Tell whether every git command in a repository would wait on its configuration, or on the
/// `HEAD` or `commondir` of its git directory. Takes the git handle and the repository. Returns the
/// answer, false when it cannot be said.
pub fn config_waits(git: &Git, start: &Path) -> bool {
    let Some(git_dir) = plain_git_dir(start) else { return false };
    match git_would_treat_as_git_directory(&git_dir) {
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
fn git_would_treat_as_git_directory(path: &Path) -> GitDirectoryReading {
    let head = path.join("HEAD");
    if is_pipe_at_name(&head) {
        return GitDirectoryReading::Waits;
    }
    if !git_accepts_head(&head) {
        return GitDirectoryReading::NotOne;
    }
    if matches!(git_opens(&path.join("commondir")), GitOpens::AWait) {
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

fn followed(pointer: &Path, prefix: &str) -> Option<PathBuf> {
    let text = regular_text(pointer)?;
    let value = text.strip_prefix(prefix)?.trim();
    if value.is_empty() {
        return None;
    }
    fs::canonicalize(pointer.parent()?.join(value)).ok()
}

/// Tell whether a path is a git directory, for the scan, the planner and the exec surface. The
/// would-wait probe reads a git directory the way git does, through its own reader. Takes the
/// path. Returns the answer.
pub fn is_git_directory(path: &Path) -> bool {
    let common = if fs::symlink_metadata(path.join("commondir")).is_ok() {
        followed(&path.join("commondir"), "")
    } else {
        Some(path.to_path_buf())
    };
    common.is_some_and(|common| valid_head(&path.join("HEAD")) && common.join("objects").is_dir() && common.join("refs").is_dir())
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

/// The most bytes of `HEAD` git reads: its 256-byte buffer, less the NUL that ends it.
const MOST_HEAD_BYTES_READ: u64 = 255;

/// The first hex digits of a detached `HEAD`: a SHA-1 id, the shortest id git reads.
const SHORTEST_ID_DIGITS: usize = 40;

/// Tell whether git 2.56.1's `validate_headref` accepts a `HEAD` (git/git tag v2.56.1, commit
/// 766ce5124ba6, `setup.c` 350-400). A link is accepted when it points into `refs/` (363-368).
/// Anything else is opened and its first 255 bytes read (374-381): a symbolic ref is `ref:`, any
/// run of git's whitespace, then `refs/` (386-391). git's whitespace is tab, line feed, carriage
/// return and space alone (`sane-ctype.h` 40, `ctype.c` 21-23). A detached `HEAD` is one whose
/// first 40 bytes are hex digits of either case, whatever follows them (396-397, `hex.c`
/// `get_oid_hex_any` 43-51 and `get_hash_hex_algop` 8-19, `hex-ll.c` `hexval_table`). Takes the
/// `HEAD`, never a pipe. Returns the answer.
fn git_accepts_head(head: &Path) -> bool {
    if fs::symlink_metadata(head).is_ok_and(|found| found.file_type().is_symlink()) {
        return fs::read_link(head).is_ok_and(|target| target.as_os_str().as_encoded_bytes().starts_with(b"refs/"));
    }
    let Ok((bytes, _)) = head_and_tail(head, MOST_HEAD_BYTES_READ, Follow::NoLinks) else { return false };
    if let Some(named) = bytes.strip_prefix(b"ref:") {
        let named = named.iter().position(|byte| !matches!(byte, b'\t' | b'\n' | b'\r' | b' ')).map_or(&[][..], |first| &named[first..]);
        if named.starts_with(b"refs/") {
            return true;
        }
    }
    bytes.get(..SHORTEST_ID_DIGITS).is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
}

/// What git, run by saw, meets when it opens a path to read it.
enum GitOpens {
    /// Something it waits on: a pipe, or its own standard output.
    AWait,
    /// A path each process sees as its own, opened by git on git's own descriptors.
    ItsOwnView,
    /// A file that saw and git both see the same.
    SharedFile,
}

/// Tell what git, run by saw, meets when it opens a path to read it. Through a path each process
/// sees as its own git reaches its own descriptors: saw runs git with the null device as input,
/// its output into a pipe saw reads, and its error output into a pipe or the null device
/// (`saw-platform` `programs::completed` and `programs::streaming::start`). git 2.56.1 opening its
/// own output waits: its read end gets nothing until git writes. Its error output waits only where
/// it is a pipe, and not every command has it there. The system resolves the rest of the path the
/// same way for saw and for git: a path that does not resolve for saw, such as one ending in `/`,
/// does not resolve for git either. Takes the path. Returns what git meets.
fn git_opens(path: &Path) -> GitOpens {
    match crate::settled_paths::per_process_path_reached(path) {
        Some(reached) if names_git_standard_output(&reached) && fs::metadata(path).is_ok_and(|found| !found.is_dir()) => GitOpens::AWait,
        Some(_) => GitOpens::ItsOwnView,
        None if is_pipe(path) => GitOpens::AWait,
        None => GitOpens::SharedFile,
    }
}

/// Tell whether a per-process path is the standard output of the process opening it: `/dev/stdout`,
/// or descriptor 1 under `/dev/fd`, `/proc/self/fd` or `/proc/thread-self/fd`. Only Linux opens
/// a pipe for reading through it. Takes the path. Returns the answer.
#[cfg(target_os = "linux")]
fn names_git_standard_output(reached: &Path) -> bool {
    use std::path::Component;
    let parts: Vec<&str> = reached
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_str().unwrap_or("\u{fffd}")),
            Component::ParentDir => Some(".."),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect();
    matches!(parts.as_slice(), ["dev", "stdout"] | ["dev", "fd", "1"] | ["proc", "self" | "thread-self", "fd", "1"])
}

#[cfg(not(target_os = "linux"))]
fn names_git_standard_output(_reached: &Path) -> bool {
    false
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
    match git_opens(path) {
        GitOpens::AWait => return Some(true),
        GitOpens::ItsOwnView => return None,
        GitOpens::SharedFile => {}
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
