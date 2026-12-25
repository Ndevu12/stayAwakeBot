//! The environment that reaches this account's own service manager and session bus.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;

#[cfg(unix)]
fn status(path: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).ok().map(|found| (found.mode() & 0o170000, found.uid()))
}

#[cfg(not(unix))]
fn status(_path: &Path) -> Option<(u32, u32)> {
    None
}

/// Return an account's runtime folder. Takes the account id and the folder given, if any.
pub fn runtime_folder(user: u32, runtime: Option<&str>) -> String {
    runtime.filter(|r| !r.is_empty()).map(String::from).unwrap_or_else(|| format!("/run/user/{user}"))
}

/// Return the environment this account's service manager is reached with, or an empty one.
pub fn user_manager_env() -> BTreeMap<OsString, OsString> {
    #[cfg(unix)]
    return user_manager_env_for(crate::account::user_id(), None, std::env::var_os("XDG_RUNTIME_DIR").as_deref());
    #[cfg(not(unix))]
    return BTreeMap::new();
}

/// Return the environment an account's service manager is reached with, or an empty one. Takes
/// the account id, the runtime folder to try first and the one saw was given.
pub fn user_manager_env_for(user: u32, runtime: Option<&str>, given: Option<&OsStr>) -> BTreeMap<OsString, OsString> {
    let first = OsString::from(runtime_folder(user, runtime));
    for folder in [Some(first.as_os_str()), given].into_iter().flatten().filter(|f| !f.is_empty()) {
        if status(Path::new(folder)) == Some((0o040000, user)) {
            let mut env = BTreeMap::from([(OsString::from("XDG_RUNTIME_DIR"), folder.to_os_string())]);
            env.extend(bus_env_in(user, folder).unwrap_or_default());
            return env;
        }
    }
    BTreeMap::new()
}

/// Return the environment a program needs to reach an account's session bus, or none. Takes the
/// account id and the runtime folder.
pub fn session_bus_env_for(user: u32, runtime: Option<&str>) -> Option<BTreeMap<OsString, OsString>> {
    bus_env_in(user, OsStr::new(&runtime_folder(user, runtime)))
}

fn bus_env_in(user: u32, folder: &OsStr) -> Option<BTreeMap<OsString, OsString>> {
    let mut socket = folder.to_os_string();
    socket.push("/bus");
    if status(Path::new(&socket))? != (0o140000, user) {
        return None;
    }
    let mut address = OsString::from("unix:path=");
    address.push(&socket);
    Some(BTreeMap::from([(OsString::from("XDG_RUNTIME_DIR"), folder.to_os_string()), (OsString::from("DBUS_SESSION_BUS_ADDRESS"), address)]))
}
