//! Follows a symbolic link at a written file's name on Windows, only where a trusted account placed
//! it, as main's writer does.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::entries::{self, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, READ_CONTROL};
use super::{Folder, open_folder};
use crate::sandbox::write::WriteError;
use crate::windows_security;

const MAX_LINKS: usize = 40;

/// What is at a name: no link, a link a writer may not follow, or a trusted symbolic link's target.
enum LinkAt {
    NotALink,
    Untrusted,
    Trusted(PathBuf),
}

/// Open the folder a file is named in, following a trusted symbolic link at the file's own name.
/// Takes the file, whether to make missing folders and their mode. Returns the open folder and the
/// name in it, or why they were not opened.
pub fn open_parent(where_: &Path, create: bool, mode: u32) -> Result<(Folder, OsString), WriteError> {
    let parent = where_.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut folder = open_folder(parent, create, mode)?;
    let mut name = where_.file_name().map(OsStr::to_os_string).ok_or_else(|| WriteError::Redirected(format!("{} names no file", where_.display())))?;
    for _ in 0..MAX_LINKS {
        let target = match folder.link_at(&name)? {
            LinkAt::NotALink => return Ok((folder, name)),
            LinkAt::Untrusted => return Err(WriteError::Redirected(format!("{} is a link", where_.display()))),
            LinkAt::Trusted(target) => target,
        };
        let Some(last) = target.file_name().map(OsStr::to_os_string) else {
            return Err(WriteError::Redirected(format!("{} is a link to a folder", where_.display())));
        };
        folder = folder.open_under(target.parent().unwrap_or(Path::new("")))?;
        name = last;
    }
    Err(WriteError::Redirected(format!("{} reaches elsewhere through too many links", where_.display())))
}

impl Folder {
    /// Look at a link at a name, held against change while it is read: whether a trusted account
    /// placed a symbolic link there, and where it points.
    fn link_at(&self, name: &OsStr) -> io::Result<LinkAt> {
        let link = self.child(name)?;
        match entries::look_at(&link) {
            Ok(found) if found.is_link => {}
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => return Ok(LinkAt::NotALink),
        }
        let held = entries::open_entry(&link, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let (opened, seen) = (entries::facts_of(&held)?, entries::look_at(&link)?);
        let acting = windows_security::current_sid();
        let trusted = entries::is_symbolic_link(&held)?
            && opened.same_entry(&seen)
            && windows_security::placed_by_trusted(
                windows_security::held_owner_sid(&held).as_deref(),
                windows_security::held_owner_sid(self.own()).as_deref(),
                windows_security::held_access_list(self.own()).as_deref(),
                acting.as_deref(),
                windows_security::administrator(),
            );
        if !trusted {
            return Ok(LinkAt::Untrusted);
        }
        Ok(LinkAt::Trusted(fs::read_link(&link)?))
    }
}
