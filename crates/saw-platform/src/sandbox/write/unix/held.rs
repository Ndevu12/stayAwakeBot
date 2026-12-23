//! Holds a folder or file open by its own name, and what a held folder tells about itself.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use super::{Folder, c_name, entries_of, is_kind, open_at, stat_at, stat_of};
use crate::env::Environment;
use crate::host_denial::Holder;

/// Hold a folder open by its own name, refusing a link there.
pub fn hold(path: &Path) -> io::Result<Folder> {
    let name = c_name(path.as_os_str())?;
    Ok(Folder(open_at(libc::AT_FDCWD, &name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)?))
}

/// Open a folder or a regular file by its own name, refusing a link there, without keeping anyone
/// from renaming or deleting it.
pub fn hold_entry(path: &Path, is_folder: bool) -> io::Result<File> {
    let flags = if is_folder { libc::O_DIRECTORY } else { libc::O_NONBLOCK };
    open_at(libc::AT_FDCWD, &c_name(path.as_os_str())?, libc::O_RDONLY | libc::O_NOFOLLOW | flags, 0).map(File::from)
}

impl Folder {
    /// Grade who owns this folder: the account saw acts for, the administrator, or another account.
    pub fn owned_by(&self, env: &Environment) -> io::Result<Holder> {
        let owner = stat_of(self.0.as_raw_fd())?.st_uid;
        Ok(if Some(owner) == crate::account::acting_uid(env) {
            Holder::Operator
        } else if owner == 0 {
            Holder::Root
        } else {
            Holder::Other
        })
    }

    /// Tell whether this folder belongs to an account and no other account may write in it.
    pub fn owned_alone_by(&self, uid: u32) -> io::Result<bool> {
        let found = stat_of(self.0.as_raw_fd())?;
        Ok(found.st_uid == uid && found.st_mode & 0o022 == 0)
    }

    /// Tell whether only this folder's owner may use it.
    pub fn is_open_to_its_owner_only(&self) -> io::Result<bool> {
        Ok(stat_of(self.0.as_raw_fd())?.st_mode & 0o777 == 0o700)
    }

    /// Tell whether this folder of the administrator's or this account's lets only an entry's owner rename or delete it.
    pub fn keeps_entries_to_their_owners(&self, uid: u32) -> io::Result<bool> {
        let found = stat_of(self.0.as_raw_fd())?;
        Ok([0, uid].contains(&found.st_uid) && found.st_mode & libc::S_ISVTX != 0)
    }

    /// Hold a folder in this folder open by its name, refusing a link there.
    pub fn hold_child(&self, name: &OsStr) -> io::Result<Folder> {
        Ok(Folder(open_at(self.0.as_raw_fd(), &c_name(name)?, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)?))
    }

    /// Create a new file in this folder by its name, refusing a link or an entry already there.
    pub fn create_file(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        Ok(File::from(open_at(self.0.as_raw_fd(), &c_name(name)?, flags, mode as libc::c_uint)?))
    }

    /// Open a regular file in this folder for reading by its name, refusing a link or anything but a regular file.
    pub fn open_regular_file(&self, name: &OsStr) -> io::Result<File> {
        let fd = open_at(self.0.as_raw_fd(), &c_name(name)?, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)?;
        if !is_kind(&stat_of(fd.as_raw_fd())?, libc::S_IFREG) {
            return Err(io::Error::other(format!("{} is not a regular file", name.to_string_lossy())));
        }
        Ok(File::from(fd))
    }

    /// Read what the system tells about the file system this folder is on, None where it cannot be read.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[allow(unsafe_code)]
    fn file_system_stats(&self) -> Option<libc::statfs> {
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the folder is open and `stats` is written by fstatfs before it is read.
        if unsafe { libc::fstatfs(self.0.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: fstatfs returned 0 and filled `stats`.
        Some(unsafe { stats.assume_init() })
    }

    /// Name the type of file system this folder is on, None where the system does not give one.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn file_system_type(&self) -> Option<u32> {
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
        Some(self.file_system_stats()?.f_type as u32)
    }

    /// Name the type of file system this folder is on: none on this system.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn file_system_type(&self) -> Option<u32> {
        None
    }

    /// Name the file system this folder is on, such as `apfs`, None where the system does not name it.
    #[cfg(target_os = "macos")]
    pub fn file_system_name(&self) -> Option<String> {
        let name = self.file_system_stats()?.f_fstypename.iter().take_while(|letter| **letter != 0).map(|letter| letter.to_ne_bytes()[0]).collect();
        String::from_utf8(name).ok()
    }

    /// Name the file system this folder is on: none on this system.
    #[cfg(not(target_os = "macos"))]
    pub fn file_system_name(&self) -> Option<String> {
        None
    }

    /// Tell whether this folder's file system is on a disk of this machine, None where the system does not say.
    #[cfg(target_os = "macos")]
    pub fn is_on_a_local_disk(&self) -> Option<bool> {
        Some(i64::from(self.file_system_stats()?.f_flags) & i64::from(libc::MNT_LOCAL) != 0)
    }

    /// Tell whether this folder's file system is on a disk of this machine: not said on this system.
    #[cfg(not(target_os = "macos"))]
    pub fn is_on_a_local_disk(&self) -> Option<bool> {
        None
    }

    /// Tell how long ago an entry was last added to or removed from this folder, None when that lies ahead or cannot be read.
    pub fn unchanged_for(&self) -> Option<Duration> {
        File::from(self.0.try_clone().ok()?).metadata().ok()?.modified().ok()?.elapsed().ok()
    }

    /// Name the device this folder is on.
    pub fn device(&self) -> io::Result<u64> {
        Ok(stat_of(self.0.as_raw_fd())?.st_dev as u64)
    }

    /// Tell whether a path names this folder itself, by device and inode.
    pub fn is_at(&self, path: &Path) -> bool {
        let Ok(name) = c_name(path.as_os_str()) else { return false };
        match (stat_at(libc::AT_FDCWD, &name), stat_of(self.0.as_raw_fd())) {
            (Ok(here), Ok(opened)) => (here.st_dev, here.st_ino) == (opened.st_dev, opened.st_ino),
            _ => false,
        }
    }

    /// Tell whether this folder was renamed to a path.
    pub fn settle_at(&mut self, path: &Path) -> bool {
        self.is_at(path)
    }

    /// Let the folder's owner add and remove entries in it, where that can be given.
    pub fn make_writable(&self) {
        let _ = self.set_own_mode(0o700);
    }

    /// List this folder's entries by name.
    pub fn names(&self) -> io::Result<Vec<OsString>> {
        entries_of(self.0.as_raw_fd())
    }

    /// Remove the empty folder held open, named by a path.
    pub fn remove_at(&mut self, path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path)
    }

    /// Read a regular file in this folder without following a link at its name: at most `limit` + 1
    /// bytes, none for anything but a regular file, an error when it cannot be opened or read.
    pub fn read_regular_entry(&self, name: &OsStr, limit: u64) -> io::Result<Option<Vec<u8>>> {
        let fd = open_at(self.0.as_raw_fd(), &c_name(name)?, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)?;
        if !is_kind(&stat_of(fd.as_raw_fd())?, libc::S_IFREG) {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        File::from(fd).take(limit + 1).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }
}
