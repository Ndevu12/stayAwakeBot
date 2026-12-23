//! Finds the repository git enters at a folder on this machine it reaches through its local
//! transport, the way upload-pack and receive-pack enter one. Nothing is run.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::super::{paths, surface, Environment};
use crate::git_dir_pointers::{finds_nothing, gitfile_target_as_git_reads, is_git_directory, may_be_a_git_directory};
use saw_platform::files::path_of_bytes;

const ENTERED_AS: [&str; 4] = ["/.git", "", ".git/.git", ".git"];
const NAME_NOT_READ: &str = "the folder's name cannot be read";
const ENTERED_BELOW_A_FOLDER: [&str; 2] = ["/.git", ".git/.git"];
const GITFILE_START: &[u8] = b"gitdir:";

/// One repository on this machine a command reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryHere {
    /// The folder `saw govern trust --repo` names it by.
    pub folder: PathBuf,
    /// Its common git directory, every link resolved.
    pub common_dir: PathBuf,
}

/// Find the repository git enters at a place: the first of `<place>/.git`, `<place>`,
/// `<place>.git/.git` and `<place>.git` that is a file or a git directory. None when git enters none.
pub(super) fn entered(place: &Path, environ: &Environment) -> Result<Option<RepositoryHere>, String> {
    let mut written = place.as_os_str().as_encoded_bytes();
    while let [rest @ .., last] = written && (*last == b'/' || *last == std::path::MAIN_SEPARATOR as u8) {
        written = rest;
    }
    for suffix in ENTERED_AS {
        let candidate = path_of_bytes(&[written, suffix.as_bytes()].concat()).ok_or_else(|| format!("{}: {NAME_NOT_READ}", place.display()))?;
        let below_a_folder = ENTERED_BELOW_A_FOLDER.contains(&suffix);
        match fs::metadata(&candidate) {
            Err(error) if finds_nothing(&error) => continue,
            Err(error) => return Err(format!("{}: {}", candidate.display(), paths::error_name(&error))),
            Ok(found) if found.is_file() => return through_a_file(&candidate, below_a_folder, environ),
            Ok(found) if found.is_dir() && is_git_directory(&candidate) => {
                let folder = if below_a_folder { candidate.parent().map_or_else(|| candidate.clone(), Path::to_path_buf) } else { candidate.clone() };
                return Ok(Some(repository_at(folder, &candidate, environ)));
            }
            Ok(_) if may_be_a_git_directory(&candidate) => return Err(format!("{}: git may take it for a git directory", candidate.display())),
            Ok(_) => {}
        }
    }
    Err(format!("{}: git enters no repository there", place.display()))
}

/// Find the repository a file git enters points at, none for a file that is no pointer.
fn through_a_file(file: &Path, below_a_folder: bool, environ: &Environment) -> Result<Option<RepositoryHere>, String> {
    if let Some(git_dir) = gitfile_target_as_git_reads(file) {
        let folder = match file.parent().filter(|_| below_a_folder) {
            Some(parent) => parent.to_path_buf(),
            None => git_dir.clone(),
        };
        return Ok(Some(repository_at(folder, &git_dir, environ)));
    }
    let mut start = Vec::new();
    let read = fs::File::open(file).and_then(|opened| opened.take(GITFILE_START.len() as u64).read_to_end(&mut start));
    read.map_err(|error| format!("{}: {}", file.display(), paths::error_name(&error)))?;
    if start.starts_with(GITFILE_START) {
        return Err(format!("{}: a pointer to a repository git may enter", file.display()));
    }
    Ok(None)
}

fn repository_at(folder: PathBuf, git_dir: &Path, environ: &Environment) -> RepositoryHere {
    RepositoryHere { folder, common_dir: paths::real_path(&surface::common_dir_of(git_dir, environ)) }
}
