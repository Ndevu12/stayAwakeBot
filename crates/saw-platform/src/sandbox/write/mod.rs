//! Writes saw's own files in one step, where they were named and nowhere else.

mod moves;
pub mod one_volume;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub use moves::{is_another_disk, move_into, new_folder, rename_beside, rename_in, set_mode};
#[cfg(unix)]
pub use unix::{Account, FdinfoSource, Folder, MountIdReaders, close_to_writes, give_to, give_to_root, hold, hold_entry, open_folder, open_parent, open_to_its_owner, owner_of, reachable_by};
#[cfg(windows)]
pub use windows::{Account, Folder, close_to_writes, give_to, give_to_root, hold, hold_entry, open_folder, open_parent, open_to_its_owner, owner_of, reachable_by};

/// What to do when the written file's name is a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtALink {
    Refuse,
    FollowTrusted,
    Replace,
}

/// The mode a written file gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The mode the file has, or the one a new file gets by default.
    AsAPlainWrite,
    Set(u32),
}

/// Why a write did not happen.
#[derive(Debug)]
pub enum WriteError {
    /// The path reaches somewhere else through a link the writer does not trust.
    Redirected(String),
    /// The file read back differently from what was written.
    NotAsWritten,
    Io(io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::Redirected(why) => write!(f, "{why}"),
            WriteError::NotAsWritten => write!(f, "the file did not read back as written"),
            WriteError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<WriteError> for io::Error {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::Io(error) => error,
            other => io::Error::other(other.to_string()),
        }
    }
}

impl From<io::Error> for WriteError {
    fn from(error: io::Error) -> Self {
        WriteError::Io(error)
    }
}

const STAGING_PREFIX: &str = ".saw-";

fn staging_name(target: &Path) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let suffix = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    format!("{STAGING_PREFIX}{:016x}{suffix}", hasher.finish())
}

/// Tell whether a name is one a file with an extension is staged under.
fn is_a_staging_name(name: &str, extension: &str) -> bool {
    let drawn = name.strip_prefix(STAGING_PREFIX).and_then(|rest| rest.strip_suffix(extension)?.strip_suffix('.'));
    drawn.is_some_and(|drawn| drawn.len() == 16 && drawn.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

/// A file's new contents, written beside it and not yet in place. Dropped, they are removed.
#[derive(Debug)]
pub struct StagedFile {
    folder: Folder,
    staged: OsString,
    name: OsString,
    in_place: bool,
}

impl StagedFile {
    /// Put the contents in place in one step.
    pub fn put_in_place(mut self) -> Result<(), WriteError> {
        self.folder.rename_to(&self.staged, &self.folder, &self.name)?;
        self.in_place = true;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.in_place {
            let _ = self.folder.remove_file(&self.staged);
        }
    }
}

/// Write a file's new contents beside it, to be put in place later.
pub fn staged_with<F>(where_: &Path, mode: Mode, at_a_link: AtALink, write: F) -> Result<StagedFile, WriteError>
where
    F: FnOnce(&mut File) -> io::Result<()>,
{
    let (folder, name) = open_target(where_, at_a_link, true)?;
    let staged = OsString::from(staging_name(where_));
    folder.stage(&name, &staged, mode, write)?;
    Ok(StagedFile { folder, staged, name, in_place: false })
}

/// Remove the files with an extension that ended runs staged in a folder and never put in place, once older than an age.
pub fn remove_abandoned(folder: &Path, extension: &str, age: Duration) {
    let Ok(folder) = open_folder(folder, false, 0o777) else { return };
    for name in folder.names().unwrap_or_default() {
        let staged = name.to_str().is_some_and(|name| is_a_staging_name(name, extension));
        if staged && folder.file_unchanged_for(&name).is_some_and(|since| since > age) {
            let _ = folder.remove_file(&name);
        }
    }
}

/// Write a file's new contents beside it and put them in place in one step. Takes the file, its
/// mode, what to do at a link at its name, and the writing. Returns nothing, or why it was not
/// written.
pub fn write_with<F>(where_: &Path, mode: Mode, at_a_link: AtALink, write: F) -> Result<(), WriteError>
where
    F: FnOnce(&mut File) -> io::Result<()>,
{
    staged_with(where_, mode, at_a_link, write)?.put_in_place()
}

/// Write bytes to a file in one step and read them back. Takes the file, the bytes, its mode and
/// what to do at a link at its name. Returns nothing, or why it was not written.
pub fn replace(where_: &Path, bytes: &[u8], mode: Mode, at_a_link: AtALink) -> Result<(), WriteError> {
    write_with(where_, mode, at_a_link, |file| file.write_all(bytes))?;
    match read_back(where_, bytes.len() as u64, at_a_link) {
        Some(read) if read == bytes => Ok(()),
        _ => Err(WriteError::NotAsWritten),
    }
}

/// Write bytes to a new file in one step and read them back, never replacing an entry at its name.
pub fn write_new(where_: &Path, bytes: &[u8], mode: Mode, at_a_link: AtALink) -> Result<(), WriteError> {
    let (folder, name) = open_target(where_, at_a_link, true)?;
    let written = staging_name(where_);
    folder.stage(OsStr::new(&written), OsStr::new(&written), mode, |file| file.write_all(bytes))?;
    if let Err(error) = folder.rename_no_replace(OsStr::new(&written), &name) {
        let _ = folder.remove(OsStr::new(&written));
        return Err(error.into());
    }
    match read_back(where_, bytes.len() as u64, at_a_link) {
        Some(read) if read == bytes => Ok(()),
        _ => Err(WriteError::NotAsWritten),
    }
}

/// Read a file saw wrote, through the folders it was written through. Takes the file, the most
/// bytes to read and how its name was written. Returns the bytes, or none when it is not a regular
/// file there.
pub fn read_back(where_: &Path, limit: u64, at_a_link: AtALink) -> Option<Vec<u8>> {
    let (folder, name) = open_target(where_, at_a_link, false).ok()?;
    folder.read_regular(&name, limit)
}

/// Remove a file saw wrote, or a link itself, leaving any folder at the name in place.
pub fn remove_file(where_: &Path) -> io::Result<()> {
    std::fs::remove_file(where_)
}

/// Make a folder and every missing folder above it. Takes the folder and its mode, or none.
/// Returns nothing, or why it was not made.
pub fn make_folder(where_: &Path, mode: Option<u32>) -> Result<(), WriteError> {
    let folder = open_folder(where_, true, 0o777)?;
    if let Some(mode) = mode {
        folder.set_own_mode(mode)?;
    }
    Ok(())
}

fn open_target(where_: &Path, at_a_link: AtALink, create: bool) -> Result<(Folder, std::ffi::OsString), WriteError> {
    if at_a_link == AtALink::FollowTrusted {
        return open_parent(where_, create, 0o777);
    }
    let parent = where_.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = where_.file_name().ok_or_else(|| WriteError::Redirected(format!("{} names no file", where_.display())))?;
    let folder = open_folder(parent, create, 0o777)?;
    if at_a_link == AtALink::Refuse && folder.is_link(name)? {
        return Err(WriteError::Redirected(format!("{} is a link", where_.display())));
    }
    Ok((folder, name.to_os_string()))
}
