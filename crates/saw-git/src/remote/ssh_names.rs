//! Reads the host an SSH name stands for from the operator's own SSH settings.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::SshPlace;
use saw_platform::programs::{self, Invocation};
use saw_platform::system_programs::{system_program, windows_system_root};

/// The words that make ssh run a command or read another file while it reads its settings.
const RUN_OR_READ_MORE: [&str; 2] = ["match", "include"];

/// The most time ssh may take to read its settings.
const SETTINGS_READ_LIMIT: Duration = Duration::from_secs(10);

/// Give the host the operator's SSH settings name for a place, without connecting or running a command they name. None when there are no
/// settings, ssh cannot read them, or reading them may run a command.
pub fn host_behind(place: &SshPlace<'_>, environment: &BTreeMap<OsString, OsString>) -> Option<String> {
    let home = environment.get(&OsString::from(if cfg!(windows) { "USERPROFILE" } else { "HOME" })).filter(|home| !home.is_empty())?;
    let settings = Path::new(home).join(".ssh").join("config");
    let destination = place.user.map_or_else(|| place.name.to_string(), |user| format!("{user}@{}", place.name));
    if destination.starts_with('-') || !settings.is_file() || may_run_a_command(&std::fs::read(&settings).ok()?) {
        return None;
    }
    let done = programs::run(&settings_read(ssh()?, (destination, port_of(place)?), settings, environment)).ok().filter(|done| done.code == Some(0))?;
    String::from_utf8_lossy(&done.stdout).lines().find_map(|line| line.strip_prefix("hostname ")).map(str::to_string)
}

/// Tell whether a line of ssh settings has ssh run a command or read another file, its first word read past the quotes, blanks and `=` ssh skips.
fn may_run_a_command(settings: &[u8]) -> bool {
    settings.split(|byte| *byte == b'\n').any(|line| {
        let unquoted: Vec<u8> = line.iter().copied().filter(|byte| *byte != b'"').collect();
        let word = unquoted.iter().skip_while(|byte| !byte.is_ascii_alphabetic() && **byte != b'#').map(|byte| byte.to_ascii_lowercase());
        RUN_OR_READ_MORE.iter().any(|names| word.clone().take(names.len()).eq(names.bytes()))
    })
}

/// Give the words that name a place's port to ssh, none for a port that is no number.
fn port_of(place: &SshPlace<'_>) -> Option<Vec<OsString>> {
    match place.port {
        None => Some(Vec::new()),
        Some(port) => port.parse::<u16>().ok().map(|port| vec!["-p".into(), port.to_string().into()]),
    }
}

/// Find the system's own ssh.
fn ssh() -> Option<PathBuf> {
    if cfg!(windows) {
        return system_program(&[&format!("{}\\System32\\OpenSSH\\ssh.exe", windows_system_root())]);
    }
    system_program(&["/usr/bin/ssh", "/bin/ssh"])
}

/// Build the ssh command that prints the settings for one destination and port.
fn settings_read(program: PathBuf, (destination, port): (String, Vec<OsString>), settings: PathBuf, environment: &BTreeMap<OsString, OsString>) -> Invocation {
    Invocation {
        program,
        args: ["-G", "-o", "CanonicalizeHostname=no", "-F"].map(String::from).to_vec(),
        paths: [vec![settings.into_os_string()], port, vec!["--".into(), destination.into()]].concat(),
        env: environment.clone(),
        timeout: SETTINGS_READ_LIMIT,
        ..Invocation::default()
    }
}
