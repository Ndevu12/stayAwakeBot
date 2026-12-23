//! What a sweep of run folders asks of a held folder on Windows: its folders and files, who may write in it, its file system and its age.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, PathBuf};
use std::time::Duration;

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationByHandleW};

use super::entries::{self, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, GENERIC_READ, OTHERS_MAY_DO_ANYTHING, OTHERS_MAY_READ_AND_WRITE, SYNCHRONIZE};
use super::{Folder, one_entry};
use crate::windows_security::access_list::{others_may_write, same_account};
use crate::windows_security::{self, ADMINISTRATORS, SYSTEM};

/// What GetDriveTypeW answers for a disk of this machine.
const DRIVE_FIXED: u32 = 3;
/// The longest file system name Windows gives, with room for its end.
const FILE_SYSTEM_NAME_LENGTH: usize = 261;

impl Folder {
    /// Hold a folder in this folder open by its name, refusing a link or junction there or on the way.
    pub fn hold_child(&self, name: &OsStr) -> io::Result<Folder> {
        one_entry(name)?;
        super::held::hold(&self.path.join(name))
    }

    /// Create a new file in this folder by its name, refusing an entry already there; while it is open, others may read and write it but not delete it.
    pub fn create_file(&self, name: &OsStr, _mode: u32) -> io::Result<File> {
        one_entry(name)?;
        OpenOptions::new().read(true).write(true).create_new(true).share_mode(OTHERS_MAY_READ_AND_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(self.path.join(name))
    }

    /// Open a regular file in this folder by its name for reading and deleting, refusing a link or a folder: an error while another keeps it from being deleted.
    pub fn claim_regular_file(&self, name: &OsStr) -> io::Result<File> {
        one_entry(name)?;
        let held = entries::open_entry(&self.path.join(name), GENERIC_READ | DELETE | SYNCHRONIZE, OTHERS_MAY_DO_ANYTHING, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let found = entries::facts_of(&held)?;
        if found.is_link || found.is_folder {
            return Err(io::Error::other(format!("{} is not a regular file", name.to_string_lossy())));
        }
        Ok(held)
    }

    /// Tell how long ago this folder last changed, None when that lies ahead or cannot be read.
    pub fn unchanged_for(&self) -> Option<Duration> {
        self.own().metadata().ok()?.modified().ok()?.elapsed().ok()
    }

    /// Tell whether this folder belongs to an account and no other account but the system and the administrators may write in it.
    pub fn owned_alone_by(&self, account: &str) -> bool {
        windows_security::held_owner_sid(self.own()).is_some_and(|owner| same_account(&owner, account)) && self.is_written_by_only(account)
    }

    /// Tell whether no account but this folder's owner, the system and the administrators may write in it.
    pub fn is_written_by_its_owner_only(&self) -> bool {
        windows_security::held_owner_sid(self.own()).is_some_and(|owner| self.is_written_by_only(&owner))
    }

    /// Tell whether no account but one, the system and the administrators may write in this folder.
    fn is_written_by_only(&self, account: &str) -> bool {
        !others_may_write(windows_security::held_access_list(self.own()).as_deref(), &[account, SYSTEM, ADMINISTRATORS])
    }

    /// Name the type of file system this folder is on: Windows names it instead.
    pub fn file_system_type(&self) -> Option<u32> {
        None
    }

    /// Name the file system this folder is on, such as `NTFS`, None where Windows does not name it.
    pub fn file_system_name(&self) -> Option<String> {
        let mut name = [0u16; FILE_SYSTEM_NAME_LENGTH];
        // SAFETY: the folder is open, and the buffer holds the length given.
        let named = unsafe {
            GetVolumeInformationByHandleW(self.own().as_raw_handle(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32)
        };
        if named == 0 {
            return None;
        }
        let end = name.iter().position(|letter| *letter == 0).unwrap_or(name.len());
        String::from_utf16(&name[..end]).ok()
    }

    /// Tell whether this folder is on a disk of this machine, by its drive.
    pub fn is_on_a_local_disk(&self) -> Option<bool> {
        let drive: PathBuf = self.path.components().take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir)).collect();
        if drive.as_os_str().is_empty() {
            return None;
        }
        let wide: Vec<u16> = drive.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the drive's name ends in NUL.
        Some(unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED)
    }
}
