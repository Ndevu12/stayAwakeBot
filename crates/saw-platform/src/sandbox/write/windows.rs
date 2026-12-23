//! Opens folders and writes files within held folders, on Windows.

mod entries;
mod held;
mod one_volume;
mod ownership;
mod run_entries;
mod trusted_links;

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use entries::{ENTRY_ITSELF, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, HOLD_A_FOLDER, OTHERS_MAY_READ_AND_WRITE};
use crate::sandbox::write::{Mode, WriteError};

pub use held::{hold, hold_entry};
pub use trusted_links::open_parent;
pub use ownership::{Account, close_to_writes, give_to, give_to_root, open_to_its_owner, owner_of, reachable_by};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// An open folder, with every folder on the way to it held open, itself last.
#[derive(Debug)]
pub struct Folder {
    path: PathBuf,
    held: Vec<File>,
    /// The folder held again where it was renamed to, against anyone else renaming it from there.
    settled: Option<File>,
}

fn is_reparse_point(found: &fs::Metadata) -> bool {
    found.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Hold one folder open, refusing a link or junction and anything that is not a folder.
fn hold_folder(path: &Path, original: &Path, access: u32, sharing: u32) -> Result<File, WriteError> {
    let held = entries::open_entry(path, access, sharing, ENTRY_ITSELF)?;
    let found = entries::facts_of(&held)?;
    if found.is_link {
        return Err(WriteError::Redirected(format!("{} reaches elsewhere through a link at {}", original.display(), path.display())));
    }
    if !found.is_folder {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, path.display().to_string()).into());
    }
    Ok(held)
}

fn checked_folder(path: &Path, original: &Path) -> Result<File, WriteError> {
    hold_folder(path, original, HOLD_A_FOLDER, OTHERS_MAY_READ_AND_WRITE)
}

/// Refuse a name that is not exactly one entry of a folder.
fn one_entry(name: &OsStr) -> io::Result<()> {
    let text = name.to_string_lossy();
    if matches!(text.as_ref(), "" | "." | "..") || text.contains(['/', '\\']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("'{text}' is not one entry of a folder")));
    }
    Ok(())
}

/// Open a folder for writing in, holding every folder on the way. Takes the folder, whether to make missing parts, and their mode. Returns the
/// open folder, or why it was not opened.
pub fn open_folder(path: &Path, create: bool, _mode: u32) -> Result<Folder, WriteError> {
    let absolute = std::path::absolute(path)?;
    let mut current = PathBuf::new();
    let mut held: Vec<File> = Vec::new();
    for part in absolute.components() {
        match part {
            Component::Prefix(_) | Component::RootDir => {
                current.push(part.as_os_str());
                if matches!(part, Component::RootDir) {
                    held.push(checked_folder(&current, path)?);
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if current.pop() {
                    held.pop();
                }
            }
            Component::Normal(name) => {
                current.push(name);
                match checked_folder(&current, path) {
                    Ok(folder) => held.push(folder),
                    Err(WriteError::Io(error)) if error.kind() == io::ErrorKind::NotFound && create => {
                        match fs::create_dir(&current) {
                            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
                            _ => {}
                        }
                        held.push(checked_folder(&current, path)?);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(Folder { path: current, held, settled: None })
}

impl Folder {
    /// Tell whether a name in this folder is a link. Takes the name. Returns the answer.
    pub fn is_link(&self, name: &OsStr) -> io::Result<bool> {
        match entries::look_at(&self.child(name)?) {
            Ok(found) => Ok(found.is_link),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn stage<F>(&self, _name: &OsStr, staging: &OsStr, _mode: Mode, write: F) -> Result<(), WriteError>
    where
        F: FnOnce(&mut File) -> io::Result<()>,
    {
        let staged = self.child(staging)?;
        let outcome = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&staged)?;
            write(&mut file)?;
            file.flush()
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&staged);
        }
        outcome.map_err(WriteError::Io)
    }

    pub(crate) fn read_regular(&self, name: &OsStr, limit: u64) -> Option<Vec<u8>> {
        self.read_regular_entry(name, limit).ok().flatten()
    }

    /// Read a regular file in this folder itself, never what a link at its name points to: at most
    /// `limit` + 1 bytes, none for anything but a regular file, an error when it cannot be opened or read.
    pub fn read_regular_entry(&self, name: &OsStr, limit: u64) -> io::Result<Option<Vec<u8>>> {
        let file = entries::open_entry(&self.child(name)?, entries::GENERIC_READ, entries::OTHERS_MAY_DO_ANYTHING, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let found = entries::facts_of(&file)?;
        if found.is_link || found.is_folder {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// Name an entry of this folder, refusing a name that is not exactly one entry.
    fn child(&self, name: &OsStr) -> io::Result<PathBuf> {
        one_entry(name)?;
        Ok(self.path.join(name))
    }

    /// The handle of this folder itself.
    fn own(&self) -> &File {
        self.held.last().expect("a held folder holds itself")
    }

    pub(crate) fn set_own_mode(&self, _mode: u32) -> io::Result<()> {
        Ok(())
    }
}

impl Folder {
    /// Open a folder under this one, refusing any link. Takes the path. Returns the open folder,
    /// or why it was not opened.
    pub fn open_under(&self, path: &Path) -> Result<Folder, WriteError> {
        open_folder(&self.path.join(path), false, 0o777)
    }

    /// Check a file in this folder is a file of its own. Takes its name and the mode. Returns
    /// nothing, or why it is not.
    pub fn set_mode_of(&self, name: &OsStr, _mode: u32) -> Result<(), WriteError> {
        let found = entries::look_at(&self.child(name)?)?;
        if found.is_link || found.is_folder {
            return Err(WriteError::Redirected(format!("{} is not a file of its own", name.to_string_lossy())));
        }
        Ok(())
    }

    /// Make a folder in this one. Takes its name and mode. Returns nothing, or why it was not made.
    pub fn make_dir(&self, name: &OsStr, _mode: u32) -> io::Result<()> {
        fs::create_dir(self.child(name)?)
    }

    /// Move an entry of this folder into another folder under a name, replacing what is there.
    /// Takes the entry, the folder and the name. Returns nothing, or why it was not moved.
    pub fn rename_to(&self, entry: &OsStr, folder: &Folder, name: &OsStr) -> io::Result<()> {
        fs::rename(self.child(entry)?, folder.child(name)?)
    }

    /// Rename an entry of this folder without replacing what has the new name. Takes the entry and
    /// the new name. Returns nothing, or why it was not renamed.
    #[allow(unsafe_code)]
    pub fn rename_no_replace(&self, entry: &OsStr, name: &OsStr) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        let wide = |path: PathBuf| path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let (from, to) = (wide(self.child(entry)?), wide(self.child(name)?));
        // SAFETY: both strings are NUL-terminated locals that outlive the call.
        let moved = unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileExW(from.as_ptr(), to.as_ptr(), 0) };
        if moved == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Copy an entry of this folder into another folder under a name, keeping times. Takes the
    /// entry, the folder and the name. Returns whether it was a folder, or why it was not copied.
    pub fn copy_into(&self, entry: &OsStr, folder: &Folder, name: &OsStr) -> io::Result<bool> {
        copy_path(&self.child(entry)?, &folder.child(name)?)
    }

    /// Give how long ago a regular file of this folder last changed, none for anything else.
    pub fn file_unchanged_for(&self, name: &OsStr) -> Option<Duration> {
        let found = fs::symlink_metadata(self.child(name).ok()?).ok()?;
        if found.is_file() { found.modified().ok()?.elapsed().ok() } else { None }
    }

    /// Remove a file or link of this folder, never a folder.
    pub fn remove_file(&self, entry: &OsStr) -> io::Result<()> {
        fs::remove_file(self.child(entry)?)
    }

    /// Remove an entry of this folder, and everything under it when it is a folder. Takes the
    /// entry. Returns nothing, or why it was not removed.
    pub fn remove(&self, entry: &OsStr) -> io::Result<()> {
        let path = self.child(entry)?;
        if fs::symlink_metadata(&path)?.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) }
    }
}

fn copy_path(from: &Path, to: &Path) -> io::Result<bool> {
    let found = fs::symlink_metadata(from)?;
    if is_reparse_point(&found) {
        return Err(io::Error::other(format!("{} is a link", from.display())));
    }
    let times = fs::FileTimes::new().set_accessed(found.accessed()?).set_modified(found.modified()?);
    if found.is_dir() {
        fs::create_dir(to)?;
        for child in fs::read_dir(from)? {
            let child = child?;
            copy_path(&child.path(), &to.join(child.file_name()))?;
        }
        entries::open_entry(to, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, OTHERS_MAY_READ_AND_WRITE, ENTRY_ITSELF)?.set_times(times)?;
        return Ok(true);
    }
    fs::copy(from, to)?;
    OpenOptions::new().write(true).open(to)?.set_times(times)?;
    Ok(false)
}
