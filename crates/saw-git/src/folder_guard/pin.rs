//! Pins the real git to the folder the stand-in judged and the repository judged from it, by real path
//! and identity.

use std::path::{Path, PathBuf};

use saw_platform::files::{identity, FileId, Follow};

use super::locate::Found;
use super::paths;
use crate::command_typing::runs_directly::read_git_line;

const FOLDER_OPTION: &str = "-C";

/// A folder held by its real path and identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Held {
    pub path: PathBuf,
    pub identity: FileId,
}

impl Held {
    /// Hold a folder by its real path and identity, or say why it cannot be read.
    pub fn of(path: &Path) -> Result<Held, String> {
        let real = paths::real_path(path);
        let found = identity(&real, Follow::NoLinks).map_err(|error| format!("the folder {} cannot be read: {error}", real.display()))?;
        Ok(Held { path: real, identity: found })
    }

    /// Tell whether a folder git names is this one, by real path and identity.
    fn is(&self, path: &Path) -> bool {
        let real = paths::real_path(path);
        real == self.path && identity(&real, Follow::NoLinks).is_ok_and(|now| now == self.identity)
    }
}

/// The repository a judgement found: its git folder, its common folder and the top of its working tree.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    pub git_dir: Held,
    pub common_dir: Held,
    pub top: Option<Held>,
}

impl Judged {
    /// Hold the folders of a repository found, or say why one cannot be read.
    pub fn of(git_dir: &Path, common_dir: &Path, top: Option<&Path>) -> Result<Judged, String> {
        Ok(Judged { git_dir: Held::of(git_dir)?, common_dir: Held::of(common_dir)?, top: top.map(Held::of).transpose()? })
    }

    /// Tell whether git, asked again, names this same repository.
    pub fn is(&self, found: &Found) -> bool {
        let same_top = match (&self.top, &found.top) {
            (Some(held), Some(top)) => held.is(top),
            (None, None) => true,
            _ => false,
        };
        self.git_dir.is(&found.git_dir) && self.common_dir.is(&found.common_dir) && same_top
    }
}

/// What a judgement read of the repository a command acts on.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Judgement {
    /// The judgement did not need to find the repository.
    #[default]
    Unread,
    /// The command acts on no repository.
    NoRepository,
    /// The command acts on this repository.
    Repository(Judged),
}

/// The real folder a git command starts in, its identity, and the command line that no longer moves it.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    pub folder: PathBuf,
    pub identity: FileId,
    pub args: Vec<String>,
}

/// A place pinned to what was judged from it.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub place: Place,
    pub judgement: Judgement,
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

    /// Pin the place to what was judged from it.
    pub fn pinned(self, judgement: Judgement) -> Pin {
        Pin { place: self, judgement }
    }
}

impl Pin {
    /// Tell whether the current folder is still the one the judgement read.
    pub fn still_holds(&self) -> bool {
        identity(Path::new("."), Follow::NoLinks).is_ok_and(|now| now == self.place.identity)
    }
}
