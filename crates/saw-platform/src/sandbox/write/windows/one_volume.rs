//! Removes an entry of a held folder and everything under it on one volume, through Windows itself.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::entries::{self, DELETE, ENTRY_ITSELF, FILE_READ_ATTRIBUTES, HOLD_A_FOLDER, OTHERS_MAY_DO_ANYTHING, OTHERS_MAY_READ_AND_WRITE};
use super::{Folder, hold_folder};
use crate::sandbox::write::one_volume::{EntryFacts, VolumeEntries, remove_on_one_volume};

/// The removal's system calls, made on Windows.
struct WindowsVolume;

impl VolumeEntries for WindowsVolume {
    type Held = File;

    fn look_at(&self, path: &Path) -> io::Result<EntryFacts> {
        entries::look_at(path)
    }

    fn hold_folder(&self, path: &Path) -> io::Result<(File, EntryFacts)> {
        let held = hold_folder(path, path, HOLD_A_FOLDER | DELETE, OTHERS_MAY_READ_AND_WRITE)?;
        let opened = entries::facts_of(&held)?;
        Ok((held, opened))
    }

    fn names(&self, folder: &File) -> io::Result<Vec<OsString>> {
        entries::names_of(folder)
    }

    fn delete_held(&self, folder: &File, _path: &Path) -> io::Result<()> {
        entries::delete_held(folder)
    }

    fn delete_entry(&self, path: &Path) -> bool {
        match entries::open_entry(path, DELETE | FILE_READ_ATTRIBUTES, OTHERS_MAY_DO_ANYTHING, ENTRY_ITSELF) {
            Ok(held) => entries::delete_held(&held).is_ok(),
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        }
    }
}

impl Folder {
    /// Remove an entry of this folder and everything under it on a volume: a link or junction
    /// itself, never what it points to, and never a folder on another volume. The mount points and
    /// folder path macOS and Linux use are not needed here. True when the entry is gone.
    pub fn remove_on_one_device(&self, name: &OsStr, device: u64, _mounts: &BTreeSet<PathBuf>, _where: &Path) -> bool {
        self.child(name).is_ok_and(|path| remove_on_one_volume(&WindowsVolume, &path, device))
    }
}
