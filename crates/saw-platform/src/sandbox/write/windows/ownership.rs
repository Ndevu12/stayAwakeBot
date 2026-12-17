//! Who owns an entry on Windows, and handing an entry to an account, each change read back.

use std::io;
use std::path::Path;
use std::time::Duration;

use crate::programs::SystemRunner;
use crate::windows_security::{self, access_list::same_account};

/// An account, by its sid.
pub type Account = String;

fn runner() -> SystemRunner {
    SystemRunner { timeout: Duration::from_secs(20) }
}

/// Name the account that owns an entry.
pub fn owner_of(path: &Path) -> io::Result<Account> {
    windows_security::owner_sid(path).ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, format!("who owns {} could not be read", path.display())))
}

/// Give an entry back to the account `owner_of` named, leaving it alone when that account owns it.
pub fn give_to(path: &Path, owner: &Account) -> io::Result<()> {
    if owner.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("no account to give {} to", path.display())));
    }
    if windows_security::owner_sid(path).is_some_and(|current| same_account(&current, owner)) {
        return Ok(());
    }
    if !windows_security::give_to(path, owner, &runner(), None) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} could not be given to that account", path.display())));
    }
    Ok(())
}

/// Give an entry to the Administrators group.
pub fn give_to_root(path: &Path) -> io::Result<()> {
    if !windows_security::give_to_administrators(path, &runner(), None) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} could not be given to an administrator", path.display())));
    }
    Ok(())
}

/// Do nothing: Windows gives folders no mode, and the lock that stops writes is the denial on the
/// folder's permissions.
pub fn close_to_writes(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Do nothing: Windows gives folders no mode.
pub fn open_to_its_owner(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Tell whether an account owns a folder and is not kept from adding or removing anything in it.
pub fn reachable_by(path: &Path, owner: &Account) -> bool {
    !owner.is_empty() && windows_security::owner_sid(path).is_some_and(|current| same_account(&current, owner)) && !windows_security::write_denied(path, owner)
}
