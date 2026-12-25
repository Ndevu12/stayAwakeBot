//! Locks a folder on Windows against an account, and reads who owns an entry and who may change it.

mod access_control;
pub mod access_list;
#[cfg(windows)]
mod platform;

use std::path::Path;

pub use access_control::{allow_writes, deny_writes, give_to, give_to_administrators};
use access_list::{AccessEntry, same_account};

/// The Administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
/// The system account.
pub const SYSTEM: &str = "S-1-5-18";
/// Whoever owns the entry the permissions list is on.
pub const OWNER_RIGHTS: &str = "S-1-3-4";

/// Tell whether this process is an administrator.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn administrator() -> bool {
    // SAFETY: IsUserAnAdmin takes no arguments.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// Tell whether this process is an administrator.
#[cfg(not(windows))]
pub fn administrator() -> bool {
    false
}

/// Tell whether this process runs elevated with the Administrators group enabled, the group Windows then gives what it creates.
pub fn elevated_administrator() -> bool {
    #[cfg(windows)]
    return administrator() && platform::elevated();
    #[cfg(not(windows))]
    false
}

/// Tell whether an owner is an account: the account itself or, for an elevated administrator, the Administrators group.
pub fn belongs_to_account(owner: Option<&str>, account: Option<&str>, elevated_administrator: bool) -> bool {
    let (Some(owner), Some(account)) = (owner.filter(|o| !o.is_empty()), account.filter(|a| !a.is_empty())) else { return false };
    same_account(owner, account) || (elevated_administrator && same_account(owner, ADMINISTRATORS))
}

/// Tell whether an owner is the account this process runs as.
pub fn belongs_to_this_account(owner: Option<&str>) -> bool {
    belongs_to_account(owner, current_sid().as_deref(), elevated_administrator())
}

/// Grade who holds a lock, against the account saw acts for: `root`, `self` or `other`.
pub fn grade(owner: Option<&str>, acting: Option<&str>) -> &'static str {
    let Some(owner) = owner.filter(|o| !o.is_empty()) else { return "other" };
    if same_account(owner, SYSTEM) || same_account(owner, ADMINISTRATORS) {
        return "root";
    }
    if acting.is_some_and(|a| !a.is_empty() && same_account(owner, a)) {
        return "self";
    }
    "other"
}

/// Tell whether a write may trust an owner: the system, the Administrators group and, unless this
/// process runs elevated, the account saw acts for.
pub fn trusted_owner(owner: Option<&str>, acting: Option<&str>, elevated: bool) -> bool {
    match grade(owner, acting) {
        "root" => true,
        "self" => !elevated,
        _ => false,
    }
}

/// Tell whether only a trusted account could have put a link where it is: the link and its folder
/// belong to trusted owners, and nobody else may change the link or the entries in that folder.
pub fn placed_by_trusted(link_owner: Option<&str>, link_list: Option<&[Option<AccessEntry>]>, folder_owner: Option<&str>, folder_list: Option<&[Option<AccessEntry>]>, acting: Option<&str>, elevated: bool) -> bool {
    if !(trusted_owner(link_owner, acting, elevated) && trusted_owner(folder_owner, acting, elevated)) {
        return false;
    }
    let mut writers: Vec<&str> = folder_owner.into_iter().chain([SYSTEM, ADMINISTRATORS, OWNER_RIGHTS]).collect();
    if let Some(acting) = acting.filter(|a| !elevated && !a.is_empty()) {
        writers.push(acting);
    }
    !access_list::others_may_write(link_list, &writers) && !access_list::others_may_write(folder_list, &writers)
}

/// Return the account this process runs as, or none.
pub fn current_sid() -> Option<String> {
    #[cfg(windows)]
    return platform::current_sid();
    #[cfg(not(windows))]
    None
}

/// Return who owns a path, or none.
pub fn owner_sid(path: &Path) -> Option<String> {
    #[cfg(windows)]
    return platform::owner_sid(path);
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Tell whether an account is locked out of adding or removing anything in a folder.
pub fn write_denied(path: &Path, sid: &str) -> bool {
    #[cfg(windows)]
    return platform::named_access_list(path).is_some_and(|entries| access_list::denies_writes(&entries, sid));
    #[cfg(not(windows))]
    {
        let _ = (path, sid);
        false
    }
}

/// Return who owns an open file, folder or link, opened with the right to read its permissions.
#[cfg(windows)]
pub fn held_owner_sid(held: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    platform::held_owner_sid(held.as_raw_handle())
}

/// Read the permissions list of an open folder, opened with the right to read it. None when it
/// cannot be read or lets everyone do anything.
#[cfg(windows)]
pub fn held_access_list(held: &std::fs::File) -> Option<Vec<Option<AccessEntry>>> {
    use std::os::windows::io::AsRawHandle;
    platform::held_access_list(held.as_raw_handle())
}

#[cfg(windows)]
fn clear_read_only(path: &str) {
    platform::clear_read_only(path);
}

#[cfg(not(windows))]
fn clear_read_only(_path: &str) {}
