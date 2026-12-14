//! Reads a repository's git directory the way git's own setup does: the `.git` file's `gitdir: `
//! pointer, the `commondir` pointer, and git's test for a git directory, all on the raw bytes.

use std::path::{Path, PathBuf};

use saw_platform::files::presence::{exists, is_folder};
use saw_platform::files::{read_regular, Follow};

/// The most bytes read from one pointer file.
const MOST_POINTER_BYTES: u64 = 1 << 20;
/// The prefix git requires at the start of a `.git` file.
const GITFILE_PREFIX: &[u8] = b"gitdir: ";

/// Name the git directory a `.git` file points at, in git's own reading: the exact `gitdir: `
/// prefix, the raw bytes after it up to any NUL, only trailing carriage returns and line feeds
/// dropped, and a relative target joined to the folder holding the file. Takes the `.git` file.
/// Returns the git directory, or none for a malformed or unreadable pointer.
pub fn gitfile_target(dot_git: &Path) -> Option<PathBuf> {
    let bytes = read_regular(dot_git, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    let target = without_line_ends(bytes.strip_prefix(GITFILE_PREFIX)?);
    if target.is_empty() {
        return None;
    }
    joined(dot_git.parent()?, target)
}

/// Name the common git directory of a git directory, in git's own reading of `commondir`: the
/// raw bytes up to any NUL, only trailing carriage returns and line feeds dropped, a relative one
/// joined to the git directory. Takes the git directory. Returns the common directory, the git
/// directory itself when it has no `commondir`, or none when that file could not be read.
pub fn common_dir(git_dir: &Path) -> Option<PathBuf> {
    let pointer = git_dir.join("commondir");
    if !exists(&pointer).ok()? {
        return Some(git_dir.to_path_buf());
    }
    let bytes = read_regular(&pointer, MOST_POINTER_BYTES, Follow::Links, None).ok()?;
    joined(git_dir, without_line_ends(&bytes))
}

/// Tell whether a path is a git directory by git's own test: a valid `HEAD` in it, and `objects`
/// and `refs` folders in its common directory. Takes the path. Returns the answer, false when it
/// could not be told.
pub fn is_git_directory(git_dir: &Path) -> bool {
    let Some(common) = common_dir(git_dir) else { return false };
    crate::waiting::valid_head(&git_dir.join("HEAD"))
        && is_folder(&common.join("objects")).unwrap_or(false)
        && is_folder(&common.join("refs")).unwrap_or(false)
}

fn without_line_ends(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
    let kept = bytes.iter().rposition(|byte| !matches!(byte, b'\r' | b'\n')).map_or(0, |last| last + 1);
    &bytes[..kept]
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
