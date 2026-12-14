//! Reads a repository's git directory pointers: the `.git` file's `gitdir: ` pointer and the
//! `commondir` pointer. The credential check reads them in canonical form only, with the git
//! directory itself: a part in any other form is an unknown, never a guess at git's reading. The
//! would-wait probe reads them exactly the way git reads them.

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

/// Name the git directory a `.git` file points at, read the way git 2.56.1 reads it (git/git tag
/// v2.56.1, commit 766ce5124ba6, `setup.c`). `read_gitfile_raw` (lines 1005-1060) takes only a
/// regular file of at most 1 MiB (1007, 1025), requires the exact `gitdir: ` prefix (1045), strips
/// every final carriage return and line feed (1049), refuses a file with nothing after the prefix
/// (1051) and keeps the rest byte for byte (1055). `read_gitfile_gently` (964-996) then reads it to
/// its first NUL, the end of a C string, and joins a relative target to the folder holding the file
/// (975-980): a target that is empty before the NUL names that folder. A `.git` file reaching a
/// path each process sees as its own is git's null input, a pipe or a descriptor git lacks, never
/// a regular file. Takes the `.git` file. Returns the git directory, or none where git finds no
/// pointer in the file or the git directory is reached through a path each process sees as its own.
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

/// Name the common git directory of a git directory, read the way git 2.56.1 reads `commondir`
/// (git/git tag v2.56.1, commit 766ce5124ba6, `setup.c` `get_common_dir_noenv`, lines 321-348).
/// Anything `lstat` finds at the name counts: it is present (328, `dir.c` `file_exists`
/// 3191-3195). git dies when it cannot read it or it is empty (329-330). Every final carriage
/// return and line feed is stripped (331-333), and the rest is read to its first NUL, the end of a
/// C string (334-339). A relative target, an empty one included, is joined to the git directory
/// (336-338). Takes the git directory. Returns the common directory, the git directory itself when
/// nothing is at `commondir`, or none where git dies. A pointer that is not a regular file, or is
/// over 1 MiB, is none too. A pointer reaching a path each process sees as its own is git's null
/// input, read empty, a pipe git waits on or dies reading, or a descriptor git lacks: none, and the
/// would-wait probe tells the wait apart before reading. A common directory reached through such a
/// path is none too.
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

/// Tell whether git, run by saw, reaches the same file at a path that saw reaches: true unless the
/// path leads through one each process sees as its own. Takes the path. Returns the answer.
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
