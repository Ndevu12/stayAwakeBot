//! Holds a folder or file open by its own name on Windows, and what a held folder tells about itself.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::Path;

use super::entries::{self, DELETE, ENTRY_ITSELF, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, HOLD_A_FOLDER, OTHERS_MAY_DO_ANYTHING, OTHERS_MAY_READ_AND_WRITE, SYNCHRONIZE};
use super::{Folder, hold_folder, one_entry, open_folder};
use crate::env::Environment;
use crate::host_denial::Holder;
use crate::windows_security;

/// Split a path into its folder and its own name, refusing a name that is not one entry.
fn named(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = path.file_name().unwrap_or_default();
    one_entry(name)?;
    Ok((path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")), name))
}

/// Hold a folder open by its own name, and every folder on the way to it, refusing a link or
/// junction anywhere. The folder itself may still be renamed until it is settled.
pub fn hold(path: &Path) -> io::Result<Folder> {
    let (parent, name) = named(path)?;
    let mut folder = open_folder(parent, false, 0o777)?;
    folder.path.push(name);
    let own = hold_folder(&folder.path, path, HOLD_A_FOLDER, OTHERS_MAY_DO_ANYTHING)?;
    folder.held.push(own);
    Ok(folder)
}

/// Open a folder or a regular file by its own name, refusing a link or junction there or on the
/// way, without keeping anyone from renaming or deleting it.
pub fn hold_entry(path: &Path, is_folder: bool) -> io::Result<File> {
    let (parent, name) = named(path)?;
    let folder = open_folder(parent, false, 0o777)?;
    let flags = if is_folder { ENTRY_ITSELF } else { FILE_FLAG_OPEN_REPARSE_POINT };
    let held = entries::open_entry(&folder.path.join(name), FILE_READ_ATTRIBUTES | SYNCHRONIZE, OTHERS_MAY_DO_ANYTHING, flags)?;
    let found = entries::facts_of(&held)?;
    if found.is_link || found.is_folder != is_folder {
        return Err(io::Error::other(format!("{} is a link or not what was asked for", path.display())));
    }
    Ok(held)
}

impl Folder {
    /// Grade who owns this folder: the account saw acts for, the administrator, or another account.
    pub fn owned_by(&self, _env: &Environment) -> io::Result<Holder> {
        let owner = windows_security::held_owner_sid(self.own());
        Ok(match windows_security::grade(owner.as_deref(), windows_security::current_sid().as_deref()) {
            "root" => Holder::Root,
            "self" => Holder::Operator,
            _ => Holder::Other,
        })
    }

    /// Name the volume this folder is on.
    pub fn device(&self) -> io::Result<u64> {
        Ok(entries::facts_of(self.own())?.volume)
    }

    /// Tell whether a path names this folder itself, by volume and file number.
    pub fn is_at(&self, path: &Path) -> bool {
        match (entries::look_at(path), entries::facts_of(self.own())) {
            (Ok(here), Ok(opened)) => here.same_entry(&opened),
            _ => false,
        }
    }

    /// Hold this folder again at the name it was renamed to, against anyone else renaming or
    /// deleting it from there. True when the path names this folder and it is held there.
    pub fn settle_at(&mut self, path: &Path) -> bool {
        let Ok(held) = entries::open_entry(path, HOLD_A_FOLDER | DELETE, OTHERS_MAY_READ_AND_WRITE, ENTRY_ITSELF) else { return false };
        match (entries::facts_of(&held), entries::facts_of(self.own())) {
            (Ok(found), Ok(opened)) if !found.is_link && found.same_entry(&opened) => {}
            _ => return false,
        }
        let Ok(absolute) = std::path::absolute(path) else { return false };
        self.settled = Some(held);
        self.path = absolute;
        true
    }

    /// Do nothing: deleting on Windows passes over the read-only mark.
    pub fn make_writable(&self) {}

    /// List this folder's entries by name, through its own handle.
    pub fn names(&self) -> io::Result<Vec<OsString>> {
        entries::names_of(self.own())
    }

    /// Delete the empty folder held where it was settled, and let go of it, which is when Windows
    /// takes its name away. An error when it was not settled there or was not deleted.
    pub fn remove_at(&mut self, path: &Path) -> io::Result<()> {
        let Some(settled) = self.settled.take() else {
            return Err(io::Error::new(io::ErrorKind::ResourceBusy, format!("{} is not held where it is deleted", path.display())));
        };
        let deleted = entries::delete_held(&settled);
        drop(settled);
        self.held.pop();
        deleted
    }
}
