//! Reads the host an SSH name stands for from the operator's own SSH settings.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{self, Invocation};
use saw_platform::system_programs::{system_program, windows_system_root};

/// The most time ssh may take to read its settings.
const SETTINGS_READ_LIMIT: Duration = Duration::from_secs(10);

/// Give the host the operator's SSH settings name for `name`, without connecting. None when there are no settings, or ssh cannot read them.
pub fn host_behind(name: &str, environment: &BTreeMap<OsString, OsString>) -> Option<String> {
    let home = environment.get(&OsString::from(if cfg!(windows) { "USERPROFILE" } else { "HOME" })).filter(|home| !home.is_empty())?;
    let settings = Path::new(home).join(".ssh").join("config");
    if name.starts_with('-') || !settings.is_file() {
        return None;
    }
    let done = programs::run(&settings_read(ssh()?, name, settings, environment)).ok().filter(|done| done.code == Some(0))?;
    String::from_utf8_lossy(&done.stdout).lines().find_map(|line| line.strip_prefix("hostname ")).map(str::to_string)
}

/// Find the system's own ssh.
fn ssh() -> Option<PathBuf> {
    if cfg!(windows) {
        return system_program(&[&format!("{}\\System32\\OpenSSH\\ssh.exe", windows_system_root())]);
    }
    system_program(&["/usr/bin/ssh", "/bin/ssh"])
}

/// Build the ssh command that prints the settings for one name.
fn settings_read(program: PathBuf, name: &str, settings: PathBuf, environment: &BTreeMap<OsString, OsString>) -> Invocation {
    Invocation {
        program,
        args: ["-G", "-o", "CanonicalizeHostname=no", "-F"].map(String::from).to_vec(),
        paths: vec![settings.into_os_string(), "--".into(), name.into()],
        env: environment.clone(),
        timeout: SETTINGS_READ_LIMIT,
        ..Invocation::default()
    }
}
