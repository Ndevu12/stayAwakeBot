//! Removes an entry of a held folder and everything under it on one device, never following a link
//! and never entering a mount point or another device, at any depth.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use super::mount_id::{MOUNTS_ARE_NAMED, MountIdReaders, mount_id};
use super::{Folder, c_name, checked, entries_of, is_kind, open_at, stat_at, stat_of};

/// Folders deeper than this are closed and reached again through `..`, checked to be the same
/// folder.
const KEPT_OPEN: usize = 512;

impl Folder {
    /// Remove an entry of this folder and everything under it on a device, never following a link
    /// nor entering another mount or device. True when the entry is gone.
    pub fn remove_on_one_device(&self, name: &OsStr, device: u64, mounts: &BTreeSet<PathBuf>, where_: &Path) -> bool {
        self.remove_on_one_device_with(name, device, mounts, where_, MountIdReaders::ALL)
    }

    /// Remove as `remove_on_one_device` does, naming mounts only by the given readers. Refused,
    /// with nothing removed, where mounts have identities and none names this folder's.
    pub fn remove_on_one_device_with(&self, name: &OsStr, device: u64, mounts: &BTreeSet<PathBuf>, where_: &Path, readers: MountIdReaders<'_>) -> bool {
        let mount = mount_id(self.0.as_raw_fd(), readers);
        if MOUNTS_ARE_NAMED && mount.is_none() {
            return false;
        }
        let bounds = Bounds { device, mounts, mount, readers };
        remove_on_one_device(self.0.as_raw_fd(), name, &bounds, where_)
    }
}

/// Where a removal may go: the device, the listed mount points, and the held folder's own mount
/// where the system names it.
struct Bounds<'a> {
    device: u64,
    mounts: &'a BTreeSet<PathBuf>,
    mount: Option<u64>,
    readers: MountIdReaders<'a>,
}

/// A folder being emptied: its name in its parent, its identity, and the entries still to remove.
struct Level {
    name: CString,
    id: (libc::dev_t, libc::ino_t),
    fd: Option<OwnedFd>,
    left: std::vec::IntoIter<OsString>,
    complete: bool,
}

enum Visit {
    Finished(bool),
    Entered(Level),
}

#[allow(unsafe_code)]
fn visit(parent: libc::c_int, name: &OsStr, bounds: &Bounds<'_>, here: &Path) -> Visit {
    let Ok(entry) = c_name(name) else { return Visit::Finished(false) };
    let found = match stat_at(parent, &entry) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Visit::Finished(true),
        Err(_) => return Visit::Finished(false),
    };
    if !is_kind(&found, libc::S_IFDIR) {
        // SAFETY: the name is NUL-terminated and the folder is open.
        return Visit::Finished(checked(unsafe { libc::unlinkat(parent, entry.as_ptr(), 0) }).is_ok());
    }
    if found.st_dev as u64 != bounds.device || bounds.mounts.contains(here) {
        return Visit::Finished(false);
    }
    let Ok(inner) = open_at(parent, &entry, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0) else { return Visit::Finished(false) };
    match stat_of(inner.as_raw_fd()) {
        Ok(opened) if (opened.st_dev, opened.st_ino) == (found.st_dev, found.st_ino) => {}
        _ => return Visit::Finished(false),
    }
    if bounds.mount.is_some() && mount_id(inner.as_raw_fd(), bounds.readers) != bounds.mount {
        return Visit::Finished(false);
    }
    // SAFETY: the folder's descriptor is open for this call.
    unsafe { libc::fchmod(inner.as_raw_fd(), 0o700) };
    let Ok(names) = entries_of(inner.as_raw_fd()) else { return Visit::Finished(false) };
    Visit::Entered(Level { name: entry, id: (found.st_dev, found.st_ino), fd: Some(inner), left: names.into_iter(), complete: true })
}

fn reopen_parent(child: &OwnedFd, id: (libc::dev_t, libc::ino_t)) -> Option<OwnedFd> {
    let parent = open_at(child.as_raw_fd(), &CString::new("..").expect("no NUL"), libc::O_RDONLY | libc::O_DIRECTORY, 0).ok()?;
    let found = stat_of(parent.as_raw_fd()).ok()?;
    ((found.st_dev, found.st_ino) == id).then_some(parent)
}

#[allow(unsafe_code)]
fn remove_on_one_device(folder: libc::c_int, name: &OsStr, bounds: &Bounds<'_>, where_: &Path) -> bool {
    let mut here = where_.join(name);
    let mut levels = match visit(folder, name, bounds, &here) {
        Visit::Finished(removed) => return removed,
        Visit::Entered(level) => vec![level],
    };
    loop {
        let depth = levels.len();
        let top = levels.last_mut().expect("a level");
        if let Some(child) = top.left.next() {
            let holder = top.fd.as_ref().expect("the deepest folder is open").as_raw_fd();
            here.push(&child);
            match visit(holder, &child, bounds, &here) {
                Visit::Finished(removed) => {
                    here.pop();
                    top.complete &= removed;
                }
                Visit::Entered(level) => {
                    if depth >= KEPT_OPEN {
                        top.fd = None;
                    }
                    levels.push(level);
                }
            }
            continue;
        }
        let done = levels.pop().expect("a level");
        here.pop();
        let done_fd = done.fd.expect("the deepest folder is open");
        let holder = match levels.last_mut() {
            None => folder,
            Some(parent) => {
                if parent.fd.is_none() {
                    let Some(reopened) = reopen_parent(&done_fd, parent.id) else { return false };
                    parent.fd = Some(reopened);
                }
                parent.fd.as_ref().expect("reopened").as_raw_fd()
            }
        };
        drop(done_fd);
        // SAFETY: the name is NUL-terminated and the folder is open.
        let removed = done.complete && checked(unsafe { libc::unlinkat(holder, done.name.as_ptr(), libc::AT_REMOVEDIR) }).is_ok();
        match levels.last_mut() {
            None => return removed,
            Some(parent) => parent.complete &= removed,
        }
    }
}
