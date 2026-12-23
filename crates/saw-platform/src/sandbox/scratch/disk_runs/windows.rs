//! What a sweep of run folders reads from a Windows system: the account by its sid, the machine, and a run folder's lock.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;
use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, HANDLE_FLAG_INHERIT, SetHandleInformation};

use super::{LOCK_FILE, Lock};
use crate::registry::{self, Data, Hive};
use crate::sandbox::write::Folder;
use crate::windows_security;

/// An account, by its sid.
pub type Account = String;

/// The registry key that holds this machine's identity.
const MACHINE_KEY: &str = r"SOFTWARE\Microsoft\Cryptography";

/// Name the account this run acts for, None where it cannot be named.
pub fn this_account() -> Option<Account> {
    windows_security::current_sid()
}

/// Give the field of a run record that names an account.
pub fn account_field(account: &Account) -> (String, Document) {
    ("sid".to_string(), Document::String(account.clone()))
}

/// Read the account a run record names.
pub fn recorded_account(record: &Value) -> Option<Account> {
    Some(record.get("sid")?.as_text()?.to_string())
}

/// Read this machine's identity, None where it cannot be read.
pub fn machine_id() -> Option<String> {
    registry::values(Hive::LocalMachine, MACHINE_KEY, false)?.into_iter().find_map(|(name, data)| match data {
        Data::Text(id) if name.eq_ignore_ascii_case("MachineGuid") && !id.trim().is_empty() => Some(id.trim().to_ascii_lowercase()),
        _ => None,
    })
}

/// Let every program this run starts hold a run folder's open lock file too, which keeps it from being deleted while any of them lives.
pub fn hold_for_this_run(lock: &File) -> io::Result<()> {
    // SAFETY: the handle is open for this call.
    if unsafe { SetHandleInformation(lock.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Find a run folder's lock file free, held by a run or a program it started, or missing.
pub fn lock_of(run: &Folder) -> Lock {
    match run.claim_regular_file(OsStr::new(LOCK_FILE)) {
        Ok(lock) => Lock::Free(lock),
        Err(error) if error.raw_os_error() == i32::try_from(ERROR_SHARING_VIOLATION).ok() => Lock::Held,
        Err(_) => Lock::Missing,
    }
}

/// Tell whether a folder belongs to an account and no other account but the system and the administrators may write in it.
pub fn owned_alone_by(folder: &Folder, account: &Account) -> bool {
    folder.owned_alone_by(account)
}

/// Tell whether a folder lets only an entry's owner rename or delete it: no Windows folder does.
pub fn keeps_entries_to_their_owners(_folder: &Folder, _account: &Account) -> bool {
    false
}

/// Tell whether no account but a folder's owner, the system and the administrators may write in it, as in a folder saw made.
pub fn is_its_owners_alone(folder: &Folder) -> bool {
    folder.is_written_by_its_owner_only()
}
