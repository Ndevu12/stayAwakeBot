//! Who owns an entry, and handing an entry or the right to write in it to an account, always the
//! entry itself and never what a link at its name points to.

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, lchown};
use std::path::Path;

use super::{c_name, checked};

/// An account, by its user id.
pub type Account = u32;

/// Name the account that owns an entry itself.
pub fn owner_of(path: &Path) -> io::Result<Account> {
    Ok(fs::symlink_metadata(path)?.uid())
}

/// Give an entry itself back to the account `owner_of` named.
pub fn give_to(path: &Path, owner: &Account) -> io::Result<()> {
    lchown(path, Some(*owner), None)
}

/// Give an entry itself to the machine's administrator, its group included.
pub fn give_to_root(path: &Path) -> io::Result<()> {
    lchown(path, Some(0), Some(0))
}

/// Let no one, the owner included, add or remove anything in a folder.
pub fn close_to_writes(path: &Path) -> io::Result<()> {
    set_mode_of_entry(path, 0o555)
}

/// Let a folder's owner, and only its owner, add and remove entries in it again.
pub fn open_to_its_owner(path: &Path) -> io::Result<()> {
    set_mode_of_entry(path, 0o700)
}

/// Tell whether an account owns a folder itself and may remove what is in it.
pub fn reachable_by(path: &Path, owner: &Account) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.uid() == *owner && found.mode() & 0o200 != 0)
}

/// Set an entry's own mode. A link at the name is refused where the system cannot change a link's.
#[allow(unsafe_code)]
fn set_mode_of_entry(path: &Path, mode: u32) -> io::Result<()> {
    let name = c_name(path.as_os_str())?;
    // SAFETY: `name` is NUL-terminated and lives across the call.
    checked(unsafe { libc::fchmodat(libc::AT_FDCWD, name.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) }).map(|_| ())
}
