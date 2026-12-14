//! Names the files git reads for the operator's global and system settings, from git-config(1), and
//! tells whether one is there but cannot be read.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::exists;

/// The folder git's own build names for the system settings when git is installed under `/usr`.
const USR_PREFIX: &str = "/usr";
const USR_SYSTEM_SETTINGS: &str = "/etc/gitconfig";

/// Which of the operator's settings a `git config` read takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scopes {
    /// The global and the system settings, read by a `git config` without a scope option.
    Both,
    /// Only the global settings, as `--global` asks.
    Global,
    /// Only the system settings, as `--system` asks, `GIT_CONFIG_NOSYSTEM` included.
    System,
}

impl Scopes {
    /// Name the scopes a `git config` read takes. Takes its arguments. Returns the scopes.
    pub fn of(args: &[String]) -> Scopes {
        if args.iter().any(|arg| arg == "--global") {
            Scopes::Global
        } else if args.iter().any(|arg| arg == "--system") {
            Scopes::System
        } else {
            Scopes::Both
        }
    }
}

/// List the settings files a `git config` read of the operator's settings takes, the null device
/// left out. A relative one names a file under the operator's own working folder. Takes the
/// scopes, the environment git runs in and the git program. Returns the files.
pub fn operator_settings_files(scopes: Scopes, env: &BTreeMap<OsString, OsString>, git: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if scopes != Scopes::System {
        files.extend(global_settings_files(env));
    }
    if scopes != Scopes::Global {
        files.extend(system_settings_file(env, git, scopes == Scopes::Both));
    }
    files.into_iter().filter(|file| !is_null_device(file)).collect()
}

/// List the global settings files git reads: none when `GIT_CONFIG_GLOBAL` is empty, that file when
/// it is set, else `$XDG_CONFIG_HOME/git/config` (`$HOME/.config/git/config` without it) and
/// `$HOME/.gitconfig`, an empty `HOME` naming the root. Takes the environment git runs in. Returns
/// the files.
pub fn global_settings_files(env: &BTreeMap<OsString, OsString>) -> Vec<PathBuf> {
    let get = |name: &str| env.get(OsStr::new(name));
    if let Some(named) = get("GIT_CONFIG_GLOBAL") {
        return if named.is_empty() { Vec::new() } else { vec![PathBuf::from(named)] };
    }
    let home = get("HOME").or_else(|| if cfg!(windows) { get("USERPROFILE") } else { None });
    let xdg = match get("XDG_CONFIG_HOME").filter(|folder| !folder.is_empty()) {
        Some(folder) => Some(joined(folder, "/git/config")),
        None => home.map(|home| joined(home, "/.config/git/config")),
    };
    xdg.into_iter().chain(home.map(|home| joined(home, "/.gitconfig"))).map(PathBuf::from).collect()
}

/// Write a folder's text followed by a tail, as git joins them, keeping the folder's bytes. Takes
/// the folder and the tail. Returns the joined text.
fn joined(folder: &OsStr, tail: &str) -> OsString {
    let mut text = folder.to_os_string();
    text.push(tail);
    text
}

/// Name the system settings file git reads: none under `GIT_CONFIG_NOSYSTEM` when it is honoured,
/// `GIT_CONFIG_SYSTEM` when set (none when empty), else `etc/gitconfig` under the folder that holds
/// git's `bin`, which is `/etc/gitconfig` for a git under `/usr`. `git var GIT_CONFIG_SYSTEM` would
/// name it with git's own authority. Takes the environment git runs in, the git program and whether
/// `GIT_CONFIG_NOSYSTEM` counts. Returns the file, or none.
pub fn system_settings_file(env: &BTreeMap<OsString, OsString>, git: &Path, honour_nosystem: bool) -> Option<PathBuf> {
    let nosystem = env.get(OsStr::new("GIT_CONFIG_NOSYSTEM"));
    if honour_nosystem && nosystem.and_then(|value| value.to_str()).is_some_and(git_turns_on) {
        return None;
    }
    if let Some(named) = env.get(OsStr::new("GIT_CONFIG_SYSTEM")) {
        return (!named.is_empty()).then(|| PathBuf::from(named));
    }
    let prefix = git.parent()?.parent()?;
    Some(if prefix == Path::new(USR_PREFIX) { PathBuf::from(USR_SYSTEM_SETTINGS) } else { prefix.join("etc").join("gitconfig") })
}

/// Tell whether git reads a boolean environment value as on: `true`, `yes` or `on` in any case, or
/// a whole number that is not zero, in decimal, octal, hexadecimal or binary, with an optional `k`, `m` or
/// `g` unit. Takes the value. Returns the answer, false for a value git refuses.
pub fn git_turns_on(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    if matches!(lowered.as_str(), "true" | "yes" | "on") {
        return true;
    }
    let number = lowered.trim_start();
    let number = number.strip_suffix(['k', 'm', 'g']).unwrap_or(number);
    let digits = number.strip_prefix(['+', '-']).unwrap_or(number);
    let (digits, radix) = if let Some(hex) = digits.strip_prefix("0x") {
        (hex, 16)
    } else if let Some(binary) = digits.strip_prefix("0b") {
        (binary, 2)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (&digits[1..], 8)
    } else {
        (digits, 10)
    };
    !digits.is_empty() && digits.chars().all(|ch| ch.is_digit(radix)) && digits.chars().any(|ch| ch != '0')
}

/// Tell whether a settings path names the system's null device, which reads empty: `/dev/null`, or
/// on Windows `nul` or `\\.\nul` in any case. Takes the path given to git. Returns the answer.
pub fn is_null_device(path: &Path) -> bool {
    if cfg!(windows) {
        let lowered = path.to_string_lossy().to_ascii_lowercase();
        matches!(lowered.as_str(), "nul" | r"\\.\nul" | "//./nul")
    } else {
        path == Path::new("/dev/null")
    }
}

/// Tell whether something is at a settings file's path that git could not read: a folder, a pipe
/// or socket, or anything that does not open for reading. A character device that opens, the null
/// device included, reads as empty. Takes the path. Returns the answer, false when nothing is there.
pub fn there_but_unreadable(path: &Path) -> bool {
    match exists(path) {
        Ok(false) => false,
        Err(_) => true,
        Ok(true) => match fs::metadata(path) {
            Ok(found) if found.is_dir() || is_pipe_or_socket(&found) => true,
            Ok(_) => fs::File::open(path).is_err(),
            Err(_) => true,
        },
    }
}

#[cfg(unix)]
fn is_pipe_or_socket(found: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    found.file_type().is_fifo() || found.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_pipe_or_socket(_found: &fs::Metadata) -> bool {
    false
}
