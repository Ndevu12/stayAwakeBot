//! What a fingerprint was read from: the command's place, options and environment, and every path
//! it read, each by identity and contents, to tell later whether it still holds.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_utils::json::writing::{to_string, Style};
use sha2::{Digest, Sha256};

use super::hex;
use crate::command_typing::command_line;
use crate::folder_guard::Environment;
use crate::operator_scopes::SETTINGS_HOME_VARIABLES;

const MOST_FILES: usize = 2000;
const ABSENT: &str = "absent";
const DOT_GIT: &str = ".git";
const GITDIR_PREFIX: &str = "gitdir: ";
const COMMON_DIR_FILE: &str = "commondir";
const VARIABLE_PREFIXES: [&str; 2] = ["GIT_", "SAW_"];
const COMPACT: Style = Style { indent: None, compact_separators: true, ensure_ascii: false };

/// The paths one fingerprint read, and how many files it read, held within saw's most.
#[derive(Debug, Default)]
pub struct Reading {
    files: Cell<usize>,
    paths: RefCell<BTreeSet<PathBuf>>,
}

impl Reading {
    /// Note a path the fingerprint read or looked for.
    pub(crate) fn read(&self, path: &Path) {
        self.paths.borrow_mut().insert(path.to_path_buf());
    }

    /// Count one more file read, or say there are more than saw reads.
    pub(crate) fn count_one(&self, path: &Path) -> Result<(), String> {
        self.files.set(self.files.get() + 1);
        if self.files.get() > MOST_FILES {
            return Err(format!("more than {MOST_FILES} files lie around {}", path.display()));
        }
        Ok(())
    }

    /// Give every path read or looked for.
    pub fn paths(&self) -> BTreeSet<PathBuf> {
        self.paths.borrow().clone()
    }
}

/// What a fingerprint was read from: the command key, where git lands from the place, and each
/// path with its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFrom {
    pub key: String,
    pub landed: Vec<String>,
    pub states: Vec<(String, String)>,
}

impl ReadFrom {
    /// Tell whether a fingerprint read from this still holds for a command key: the same key, and
    /// every path in the same state, none of them unreadable.
    pub fn still_holds(&self, key: &str) -> bool {
        self.key == key
            && self.landed.first().is_some_and(|place| where_git_lands(Path::new(place)).as_ref() == Some(&self.landed))
            && self.states.iter().all(|(path, state)| state_of(Path::new(path)).as_deref() == Some(state.as_str()))
    }
}

/// Follow links, a `.git` file and `commondir` from a place to its git and common folders: the place,
/// its real path, and each folder's real path and identity. None for anything not followed.
pub fn where_git_lands(place: &Path) -> Option<Vec<String>> {
    let real_place = fs::canonicalize(place).ok()?;
    let git_dir = real_place.ancestors().find_map(|at| git_folder_at(at).transpose()).transpose().ok()??;
    let common_dir = match fs::read_to_string(git_dir.join(COMMON_DIR_FILE)) {
        Ok(named) => git_dir.join(named.trim_end_matches(['\n', '\r'])),
        Err(error) if is_absent(error.kind()) => git_dir.clone(),
        Err(_) => return None,
    };
    let mut landed = vec![place.to_str()?.to_string(), real_place.to_str()?.to_string()];
    for folder in [&git_dir, &common_dir] {
        let real = fs::canonicalize(folder).ok()?;
        landed.extend([real.to_str()?.to_string(), folder_identity(&fs::metadata(&real).ok()?)]);
    }
    Some(landed)
}

/// Find the git folder a folder holds: its `.git` folder, the one its `.git` file names, or the
/// folder itself when it is a git folder. None when it holds none, an error when it cannot be read.
fn git_folder_at(at: &Path) -> Result<Option<PathBuf>, ()> {
    let dot_git = at.join(DOT_GIT);
    match fs::metadata(&dot_git) {
        Ok(found) if found.is_dir() => return Ok(Some(dot_git)),
        Ok(_) => {
            let text = fs::read_to_string(&dot_git).map_err(|_| ())?;
            let named = text.lines().next().and_then(|line| line.strip_prefix(GITDIR_PREFIX)).ok_or(())?;
            return Ok(Some(at.join(named.trim())));
        }
        Err(error) if is_absent(error.kind()) => {}
        Err(_) => return Err(()),
    }
    Ok(crate::folder_guard::surface::is_git_directory(at).then(|| at.to_path_buf()))
}

/// Record the state of each path, none when any cannot be read or named as text.
pub fn states_of<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> Option<Vec<(String, String)>> {
    paths.into_iter().map(|path| Some((path.to_str()?.to_string(), state_of(path)?))).collect()
}

/// Key a command by what bears on its fingerprint: the folder, git's options before the
/// subcommand, the variables git and saw read, and the real git. None for a command not read plainly.
pub fn command_key(folder: &Path, args: &[String], environ: &Environment, real: &Path) -> Option<String> {
    let located = command_line::read(args, folder, &|_, _| None);
    let subcommand = located.subcommand.as_ref().filter(|_| located.readable)?;
    let before = args.len().checked_sub(located.rest.len() + 1)?;
    if args.get(before) != Some(subcommand) {
        return None;
    }
    let mut variables: Vec<(&String, &String)> = environ.iter().filter(|(name, _)| read_by_git_or_saw(name)).collect();
    variables.sort();
    let git = identity(&fs::metadata(real).ok()?);
    to_string(&(folder.to_str()?, &args[..before], variables, real.to_str()?, git), COMPACT).ok()
}

fn read_by_git_or_saw(name: &str) -> bool {
    VARIABLE_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) || SETTINGS_HOME_VARIABLES.contains(&name)
}

/// Describe a path by identity and contents: a file by its sha256, a folder by its names, a link
/// by its target and what it points to, an absent path as absent. None when it cannot be read.
pub fn state_of(path: &Path) -> Option<String> {
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if is_absent(error.kind()) => return Some(ABSENT.into()),
        Err(_) => return None,
    };
    if !found.file_type().is_symlink() {
        return described(path, &found);
    }
    let target = fs::read_link(path).ok()?;
    let pointed = match fs::metadata(path) {
        Ok(pointed) => described(path, &pointed)?,
        Err(error) if is_absent(error.kind()) => ABSENT.into(),
        Err(_) => return None,
    };
    Some(format!("link {} {} -> {pointed}", identity(&found), hex(&Sha256::digest(target.as_os_str().as_encoded_bytes()))))
}

fn is_absent(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// Describe what a path holds once its links are followed.
fn described(path: &Path, found: &Metadata) -> Option<String> {
    let contents = if found.is_dir() {
        let mut names = Vec::new();
        for child in fs::read_dir(path).ok()? {
            names.push(child.ok()?.file_name().as_encoded_bytes().to_vec());
        }
        names.sort();
        hex(&Sha256::digest(names.join(&0u8)))
    } else if found.is_file() {
        hex(&Sha256::digest(fs::read(path).ok()?))
    } else {
        String::new()
    };
    let identity = if found.is_dir() { folder_identity(found) } else { identity(found) };
    Some(format!("{identity} {contents}"))
}

/// Name a folder's identity without its times, which change with every name written in it: what
/// it holds is named by its names, and every file read in it by its own state.
#[cfg(unix)]
fn folder_identity(found: &Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!("dir {}:{} {}:{} {:o}", found.dev(), found.ino(), found.uid(), found.gid(), found.mode())
}

/// Name a folder's identity without its times, which change with every name written in it.
#[cfg(not(unix))]
fn folder_identity(found: &Metadata) -> String {
    format!("dir {}", found.permissions().readonly())
}

/// Name a path's identity: its kind, device, inode, owner, mode, size and times to the nanosecond.
#[cfg(unix)]
fn identity(found: &Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    let kind = if found.is_dir() { "dir" } else if found.is_file() { "file" } else { "other" };
    format!("{kind} {}:{} {}:{} {:o} {} {}.{} {}.{}", found.dev(), found.ino(), found.uid(), found.gid(), found.mode(), found.size(),
            found.mtime(), found.mtime_nsec(), found.ctime(), found.ctime_nsec())
}

/// Name a path's identity: its kind, size, attributes and time written to the nanosecond.
#[cfg(not(unix))]
fn identity(found: &Metadata) -> String {
    let kind = if found.is_dir() { "dir" } else if found.is_file() { "file" } else { "other" };
    let written = found.modified().ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map(|since| since.as_nanos());
    format!("{kind} {} {written:?} {}", found.len(), found.permissions().readonly())
}
