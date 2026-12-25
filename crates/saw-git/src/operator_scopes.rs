//! Names the files git reads for the operator's global and system settings, as `git var` names
//! them, and tells whether one is there but cannot be read.

use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::env::environment_key;
use saw_platform::files::presence::exists;

use crate::calls::{SCOPE_FILE_VARIABLES, VAR_SCOPE_FILE};
use crate::operator_settings::settings_answer;
use crate::settled_paths::settled_path;
use crate::Git;

/// The variables outside git's own `GIT_` names that change which settings files git reads.
pub const SETTINGS_HOME_VARIABLES: &[&str] = &["HOME", "XDG_CONFIG_HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"];

/// Each name `git var` is asked for, with the most files it names.
const MOST_SCOPE_FILES: &[(&str, usize)] = &[("GIT_CONFIG_SYSTEM", 1), ("GIT_CONFIG_GLOBAL", 2)];

/// List the global and system settings files `git var` names, the null device left out.
/// None when git did not name them exactly.
pub fn scope_files(git: &Git) -> Option<Vec<PathBuf>> {
    if git.inherited.iter().any(|(name, value)| names_a_scope_file(name) && !is_plain_path(value)) {
        return None;
    }
    let mut files = Vec::new();
    for (name, most) in MOST_SCOPE_FILES {
        let named = named_files(git, name)?;
        if named.len() > *most {
            return None;
        }
        files.extend(named);
    }
    Some(files.into_iter().filter(|file| !is_null_device(file)).collect())
}

/// Tell whether each settings file `git var` names is one readable file every process opens.
pub fn scope_files_read_alike(git: &Git) -> bool {
    scope_files(git).is_some_and(|files| {
        files.iter().all(|file| settled_path(file).is_some_and(|settled| !there_but_unreadable(&settled)))
    })
}

fn names_a_scope_file(name: &OsStr) -> bool {
    let name = environment_key(name);
    SETTINGS_HOME_VARIABLES.iter().chain(SCOPE_FILE_VARIABLES).any(|wanted| name == *wanted)
}

/// Whether a variable's value names a path `git var` prints unchanged on one line.
fn is_plain_path(value: &OsStr) -> bool {
    !value.as_encoded_bytes().contains(&b'\n') && !Path::new(value).components().any(|part| part == Component::ParentDir)
}

/// The files `git var` prints for one name, one per line.
fn named_files(git: &Git, name: &str) -> Option<Vec<PathBuf>> {
    let done = settings_answer(git, None, VAR_SCOPE_FILE.with(&[name]))?;
    match done.code {
        Some(0) => done.stdout.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).map(path_of_git_bytes).collect(),
        Some(1) if done.stdout.is_empty() => Some(Vec::new()),
        _ => None,
    }
}

/// Name a path from git's bytes, none on Windows for bytes that are not UTF-8.
pub(crate) fn path_of_git_bytes(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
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

/// List the files git reads the operator's own settings from, system and global scopes and what they
/// include, each once, in git's order. None when git could not list them.
pub fn operator_settings_files(git: &Git) -> Option<Vec<PathBuf>> {
    let done = git.run(&crate::Request::new(None, crate::calls::OPERATOR_SETTINGS_FILES.call())).ok().filter(|done| done.succeeded())?;
    let mut files: Vec<PathBuf> = Vec::new();
    for origin in done.stdout.split(|byte| *byte == 0).step_by(2) {
        let Some(path) = origin.strip_prefix(b"file:").and_then(path_of_git_bytes) else { continue };
        if !files.contains(&path) {
            files.push(path);
        }
    }
    Some(files)
}
