//! Reads the `.git` file and `commondir` pointers.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::exists;
use saw_platform::files::{read_regular, Follow};

use crate::settled_paths::per_process_path_reached;

/// The most bytes read from one pointer file.
const MOST_POINTER_BYTES: u64 = 1 << 20;
/// The prefix git requires at the start of a `.git` file.
const GITFILE_PREFIX: &[u8] = b"gitdir: ";
/// The most bytes read from `HEAD`, room for a long branch name. git's `validate_headref` checks
/// the first 255 bytes, which hold the whole canonical `ref: refs/` prefix.
const MOST_HEAD_BYTES: u64 = 4096;
/// The start of a `HEAD` that names a branch.
const SYMBOLIC_HEAD_PREFIX: &[u8] = b"ref: refs/";
/// The bytes git never allows in a reference name.
const NOT_IN_A_REFERENCE: &[u8] = b"~^:?*[\\";
/// The entries that, all present, let git take a folder for a git directory.
const GIT_DIRECTORY_ENTRIES: [&str; 3] = ["HEAD", "objects", "refs"];
/// The entries a linked worktree's git directory holds.
const LINKED_GIT_DIRECTORY_ENTRIES: [&str; 2] = ["commondir", "gitdir"];

/// Name the git directory a `.git` file points at, accepting only canonical text: the exact
/// `gitdir: ` prefix and a non-empty target with no NUL or carriage return and at most one final
/// line feed. A relative target is joined to the folder holding the file. Takes the `.git` file.
/// Returns the git directory, or none for any other text or an unreadable pointer.
pub fn gitfile_target(dot_git: &Path) -> Option<PathBuf> {
    let bytes = read_regular(dot_git, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    joined(dot_git.parent()?, canonical_pointer(bytes.strip_prefix(GITFILE_PREFIX)?)?)
}

/// Name the common git directory of a git directory, accepting only canonical `commondir` text: a
/// non-empty target with no NUL or carriage return and at most one final line feed, a relative one
/// joined to the git directory. Takes the git directory. Returns the common directory, the git
/// directory itself when it has no `commondir`, or none for any other text or an unreadable file.
pub fn common_dir(git_dir: &Path) -> Option<PathBuf> {
    let pointer = git_dir.join("commondir");
    if !exists(&pointer).ok()? {
        return Some(git_dir.to_path_buf());
    }
    let bytes = read_regular(&pointer, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    joined(git_dir, canonical_pointer(&bytes)?)
}

/// Tell whether a path is a git directory in canonical form. Its `HEAD` is a regular file, not a
/// link, of at most 4096 bytes, holding exactly `ref: refs/<name>`, the name printable ASCII or
/// bytes from 0x80 up, or a 40 or 64 character lowercase object id, with at most one final line
/// feed. Its common directory holds `objects` and `refs` folders this user can search. Takes the
/// path. Returns the answer, false for anything else.
pub fn is_git_directory(git_dir: &Path) -> bool {
    let Some(common) = common_dir(git_dir) else { return false };
    canonical_head(&git_dir.join("HEAD")) && searchable_folder(&common.join("objects")) && searchable_folder(&common.join("refs"))
}

/// Tell whether git could take a path for a git directory by any reading: a folder holding entries
/// named `HEAD`, `objects` and `refs` of any kind, or one named `commondir` or `gitdir`.
pub fn may_be_a_git_directory(folder: &Path) -> bool {
    let a_folder_or_unknown = match fs::metadata(folder) {
        Ok(found) => found.is_dir(),
        Err(error) => !finds_nothing(&error),
    };
    a_folder_or_unknown
        && (GIT_DIRECTORY_ENTRIES.iter().all(|name| may_hold(folder, name)) || LINKED_GIT_DIRECTORY_ENTRIES.iter().any(|name| may_hold(folder, name)))
}

/// Tell whether a folder may hold an entry of a name, a link that leads nowhere included: anything but
/// a lookup that finds nothing.
fn may_hold(folder: &Path, name: &str) -> bool {
    fs::symlink_metadata(folder.join(name)).map_or_else(|error| !finds_nothing(&error), |_| true)
}

/// Tell whether a lookup error says nothing is at the path.
pub fn finds_nothing(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)
}

/// The git directory a `.git` file points at, in git's reading.
pub fn gitfile_target_as_git_reads(dot_git: &Path) -> Option<PathBuf> {
    if !seen_alike_by_git(dot_git) {
        return None;
    }
    let bytes = read_regular(dot_git, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    let target = without_final_line_ends(bytes.strip_prefix(GITFILE_PREFIX)?);
    if target.is_empty() {
        return None;
    }
    joined(dot_git.parent()?, before_first_nul(target)).filter(|git_dir| seen_alike_by_git(git_dir))
}

/// The common directory a `commondir` names, in git's reading.
pub fn common_dir_as_git_reads(git_dir: &Path) -> Option<PathBuf> {
    let pointer = git_dir.join("commondir");
    if fs::symlink_metadata(&pointer).is_err() {
        return Some(git_dir.to_path_buf());
    }
    if !seen_alike_by_git(&pointer) {
        return None;
    }
    let bytes = read_regular(&pointer, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    if bytes.is_empty() {
        return None;
    }
    joined(git_dir, before_first_nul(without_final_line_ends(&bytes))).filter(|common| seen_alike_by_git(common))
}

/// True unless the path leads through one each process sees as its own.
fn seen_alike_by_git(path: &Path) -> bool {
    per_process_path_reached(path).is_none()
}

fn without_final_line_ends(bytes: &[u8]) -> &[u8] {
    let kept = bytes.iter().rposition(|byte| !matches!(byte, b'\r' | b'\n')).map_or(0, |last| last + 1);
    &bytes[..kept]
}

fn before_first_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or(bytes)
}

fn canonical_pointer(bytes: &[u8]) -> Option<&[u8]> {
    let target = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    (!target.is_empty() && !target.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))).then_some(target)
}

fn canonical_head(head: &Path) -> bool {
    let regular = fs::symlink_metadata(head).is_ok_and(|found| found.file_type().is_file() && found.len() <= MOST_HEAD_BYTES);
    let Some(bytes) = regular.then(|| read_regular(head, MOST_HEAD_BYTES, Follow::NoLinks, None).ok()).flatten() else { return false };
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    match text.strip_prefix(SYMBOLIC_HEAD_PREFIX) {
        Some(name) => !name.is_empty() && name.iter().all(|byte| (byte.is_ascii_graphic() || *byte >= 0x80) && !NOT_IN_A_REFERENCE.contains(byte)),
        None => matches!(text.len(), 40 | 64) && text.iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)),
    }
}

/// Tell whether a path is a folder this user can search: looking up `.` inside it succeeds only
/// with search permission on it, the test `access(X_OK)` makes. Takes the path. Returns the answer.
fn searchable_folder(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|found| found.is_dir()) && fs::metadata(path.join(".")).is_ok()
}

#[cfg(unix)]
fn joined(base: &Path, target: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let target = Path::new(std::ffi::OsStr::from_bytes(target));
    Some(if target.is_absolute() { target.to_path_buf() } else { base.join(target) })
}

#[cfg(not(unix))]
fn joined(base: &Path, target: &[u8]) -> Option<PathBuf> {
    let target = PathBuf::from(std::str::from_utf8(target).ok()?);
    Some(if target.is_absolute() { target } else { base.join(target) })
}
