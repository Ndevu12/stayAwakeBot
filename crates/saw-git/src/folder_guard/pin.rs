//! Pins the real git to the folder the stand-in judged: its real path, its identity, and the identity
//! of the git folder judged from it.

use std::path::{Path, PathBuf};

use saw_platform::files::{identity, FileId, Follow};

use super::paths;
use crate::command_typing::runs_directly::read_git_line;

const FOLDER_OPTION: &str = "-C";

/// The repository a judgement found, by its git folder.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    pub git_dir: PathBuf,
}

/// The real folder a git command starts in, its identity, and the command line that no longer moves it.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    pub folder: PathBuf,
    pub identity: FileId,
    pub args: Vec<String>,
}

/// A place pinned to the git folder judged from it, by that folder's identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub place: Place,
    pub git_dir: Option<(PathBuf, FileId)>,
}

impl Place {
    /// Hold the real folder a git command starts in, each `-C` followed, none for a folder that cannot be read.
    pub fn of(folder: &Path, args: &[String]) -> Option<Place> {
        let line = read_git_line(args);
        let moves: Vec<usize> = (0..line.subcommand.unwrap_or(args.len())).filter(|at| args[*at] == FOLDER_OPTION).collect();
        if (!line.read && args.iter().any(|arg| arg == FOLDER_OPTION)) || moves.len() != line.folders.len() {
            return None;
        }
        let typed = line.folders.iter().filter(|named| !named.is_empty()).fold(folder.to_path_buf(), |at, named| at.join(named));
        let real = paths::real_path(&typed);
        let identity = identity(&real, Follow::NoLinks).ok()?;
        let args = args.iter().enumerate().filter(|(at, _)| !moves.iter().any(|moved| at == moved || *at == moved + 1)).map(|(_, arg)| arg.clone()).collect();
        Some(Place { folder: real, identity, args })
    }

    /// Pin the place to the repository judged from it, or to no repository, or say why its git folder cannot be read.
    pub fn pinned(self, judged: Option<&Judged>) -> Result<Pin, String> {
        let Some(judged) = judged else { return Ok(Pin { git_dir: None, place: self }) };
        let git_dir = paths::real_path(&judged.git_dir);
        let found = identity(&git_dir, Follow::NoLinks).map_err(|error| format!("the git folder {} cannot be read: {error}", git_dir.display()))?;
        Ok(Pin { git_dir: Some((git_dir, found)), place: self })
    }
}

impl Pin {
    /// Tell whether the current folder and the git folder are still the ones the judgement read.
    pub fn still_holds(&self) -> bool {
        let same = |path: &Path, judged: FileId| identity(path, Follow::NoLinks).is_ok_and(|now| now == judged);
        same(Path::new("."), self.place.identity) && self.git_dir.as_ref().is_none_or(|(git_dir, found)| same(git_dir, *found))
    }
}
