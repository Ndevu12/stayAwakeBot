//! Which shell startup files turn the check on for new terminals, in the shell the operator uses.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::shell_files::home;

const ZSHRC: &str = ".zshrc";
pub const BASHRC: &str = ".bashrc";
const PROFILE: &str = ".profile";
/// The files a bash login shell looks for, in its order: it reads the first one present.
const BASH_LOGIN: [&str; 3] = [".bash_profile", ".bash_login", PROFILE];
/// The shells that read `.profile` alone.
const PROFILE_SHELLS: [&str; 5] = ["sh", "dash", "ash", "ksh", "mksh"];

/// List the files to turn the check on in: those present, and those a new terminal reads.
pub fn to_turn_on() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = every().into_iter().filter(|file| file.is_file()).collect();
    for file in read_in_a_new_terminal(files.is_empty()) {
        if !files.contains(&file) {
            files.push(file);
        }
    }
    files
}

/// List every file saw may have turned the check on in.
pub fn every() -> Vec<PathBuf> {
    let Some(home) = home() else { return Vec::new() };
    let mut files = vec![home.join(ZSHRC), home.join(BASHRC)];
    files.extend(BASH_LOGIN.iter().map(|name| home.join(name)));
    let zshrc = zshrc(&home);
    if !files.contains(&zshrc) {
        files.insert(0, zshrc);
    }
    files
}

/// Name the operator's shell when it reads none of the files saw writes.
pub fn shell_without_a_file() -> Option<String> {
    operators_shell().filter(|shell| !["zsh", "bash"].contains(&shell.as_str()) && !PROFILE_SHELLS.contains(&shell.as_str()))
}

/// List the files a new terminal of the operator's shell reads.
fn read_in_a_new_terminal(none_present: bool) -> Vec<PathBuf> {
    let Some(home) = home() else { return Vec::new() };
    match operators_shell().as_deref() {
        Some("zsh") => vec![zshrc(&home)],
        Some("bash") if cfg!(windows) => vec![home.join(BASHRC)],
        Some("bash") => vec![home.join(BASHRC), read_by_a_bash_login(&home)],
        Some(shell) if PROFILE_SHELLS.contains(&shell) => vec![home.join(PROFILE)],
        _ if none_present => vec![home.join(PROFILE)],
        _ => Vec::new(),
    }
}

/// Give the file a bash login shell reads, `.profile` when none is present: a new `.bash_profile` would hide it.
fn read_by_a_bash_login(home: &Path) -> PathBuf {
    BASH_LOGIN.iter().map(|name| home.join(name)).find(|file| file.is_file()).unwrap_or_else(|| home.join(PROFILE))
}

/// Give the `.zshrc` zsh reads, in the folder `ZDOTDIR` names or the home folder.
fn zshrc(home: &Path) -> PathBuf {
    env::var_os("ZDOTDIR").map(PathBuf::from).filter(|folder| folder.is_absolute()).unwrap_or_else(|| home.to_path_buf()).join(ZSHRC)
}

/// Give the name of the shell the operator uses. On Windows that is Git Bash, which makes a login file that reads `.bashrc`.
fn operators_shell() -> Option<String> {
    if cfg!(windows) {
        return Some("bash".into());
    }
    let shell: OsString = env::var_os("SHELL")?;
    Some(Path::new(&shell).file_name()?.to_string_lossy().into_owned())
}
