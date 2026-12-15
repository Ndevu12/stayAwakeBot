//! Finds the home folder the way Python's `os.path.expanduser("~")` finds it, from variables in
//! the operating system's form.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// Find the home folder. Takes the variables. Returns `HOME` with its trailing slashes dropped, else
/// the account database's home, else `~`.
#[cfg(unix)]
pub fn home_of(variables: &BTreeMap<OsString, OsString>) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let home: OsString = match variables.get(OsStr::new("HOME")) {
        Some(home) => home.clone(),
        None => crate::account::home_folder().map(PathBuf::into_os_string).unwrap_or_else(|| "~".into()),
    };
    let bytes = home.as_bytes();
    let kept = bytes.len() - bytes.iter().rev().take_while(|byte| **byte == b'/').count();
    PathBuf::from(if kept == 0 { OsStr::new("/") } else { OsStr::from_bytes(&bytes[..kept]) })
}

/// Find the home folder. Takes the variables. Returns `USERPROFILE`, else `HOMEDRIVE` followed by
/// `HOMEPATH`, else `~`.
#[cfg(windows)]
pub fn home_of(variables: &BTreeMap<OsString, OsString>) -> PathBuf {
    if let Some(profile) = variables.get(OsStr::new("USERPROFILE")) {
        return PathBuf::from(profile);
    }
    match (variables.get(OsStr::new("HOMEDRIVE")), variables.get(OsStr::new("HOMEPATH"))) {
        (drive, Some(path)) => {
            let mut home = drive.cloned().unwrap_or_default();
            home.push(path);
            PathBuf::from(home)
        }
        _ => PathBuf::from("~"),
    }
}

/// Find the home folder where no home is known. Returns `~`.
#[cfg(not(any(unix, windows)))]
pub fn home_of(_variables: &BTreeMap<OsString, OsString>) -> PathBuf {
    PathBuf::from("~")
}
