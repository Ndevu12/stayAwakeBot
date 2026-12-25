//! What a sweep of run folders reads from a Unix system: the account by its number, the machine, and a run folder's lock.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;

use super::{LOCK_FILE, Lock};
use crate::sandbox::write::Folder;

/// An account, by its number.
pub type Account = u32;

/// Name the account this run acts for, None where it cannot be named.
pub fn this_account() -> Option<Account> {
    super::super::user_id()
}

/// Give the field of a run record that names an account.
pub fn account_field(account: &Account) -> (String, Document) {
    ("uid".to_string(), Document::Number(u64::from(*account).into()))
}

/// Read the account a run record names.
pub fn recorded_account(record: &Value) -> Option<Account> {
    match record.get("uid") {
        Some(Value::Integer(uid)) => u32::try_from(uid).ok(),
        _ => None,
    }
}

/// Read this machine's identity, None where it cannot be read.
#[cfg(not(target_os = "macos"))]
pub fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok().map(|text| text.trim().to_string()).filter(|id| !id.is_empty()))
}

/// Read this machine's identity, None where it cannot be read.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn machine_id() -> Option<String> {
    let mut id = [0u8; 16];
    let wait = libc::timespec { tv_sec: 1, tv_nsec: 0 };
    // SAFETY: `id` has the 16 bytes gethostuuid writes, and `wait` lives for the call.
    if unsafe { libc::gethostuuid(id.as_mut_ptr(), &raw const wait) } != 0 || id == [0; 16] {
        return None;
    }
    Some(id.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Lock a run folder's lock file for this run, and let every program the run starts hold the open file, and with it the lock, too.
#[allow(unsafe_code)]
pub fn hold_for_this_run(lock: &File) -> io::Result<()> {
    lock.lock()?;
    // SAFETY: the descriptor is open for this call.
    if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, 0) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Find a run folder's lock file free, held by a run or a program it started, or missing.
pub fn lock_of(run: &Folder) -> Lock {
    match run.open_regular_file(OsStr::new(LOCK_FILE)) {
        Ok(lock) if lock.try_lock().is_ok() => Lock::Free(lock),
        Ok(_) => Lock::Held,
        Err(_) => Lock::Missing,
    }
}

/// Tell whether a folder belongs to an account and no other account may write in it.
pub fn owned_alone_by(folder: &Folder, account: &Account) -> bool {
    folder.owned_alone_by(*account).unwrap_or(false)
}

/// Tell whether a folder of the administrator's or an account's lets only an entry's owner rename or delete it.
pub fn keeps_entries_to_their_owners(folder: &Folder, account: &Account) -> bool {
    folder.keeps_entries_to_their_owners(*account).unwrap_or(false)
}

/// Tell whether a folder is an account's own and closed to others, like a run folder saw made.
pub fn is_private_to(folder: &Folder, account: &Account) -> bool {
    owned_alone_by(folder, account) && folder.is_open_to_its_owner_only().unwrap_or(false)
}
