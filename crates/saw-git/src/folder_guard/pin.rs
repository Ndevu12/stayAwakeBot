//! Pins the real git to the repository the stand-in judged: its git folder and working tree by real
//! path, and the identity of that git folder when it was judged.

use std::path::Path;

use saw_platform::files::{identity, FileId, Follow};

use super::paths;
use crate::command_typing::runs_directly::read_git_line;

const SETS_UP_NO_REPOSITORY: [&str; 6] = ["clone", "init", "init-db", "receive-pack", "upload-archive", "upload-pack"];
const NO_IMPLICIT_WORK_TREE: (&str, &str) = ("GIT_IMPLICIT_WORK_TREE", "0");

/// The repository a judgement read: its git folder, its working tree, and the git folder's identity.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub git_dir: String,
    pub work_tree: Option<String>,
    pub identity: FileId,
}

impl Pin {
    /// Read the pin of a repository by its git folder and working tree, or why it cannot be pinned.
    pub fn of(git_dir: &Path, work_tree: Option<&Path>) -> Result<Pin, String> {
        let real_git_dir = paths::real_path(git_dir);
        let identity = identity(&real_git_dir, Follow::NoLinks).map_err(|error| format!("the git folder {} cannot be read: {error}", real_git_dir.display()))?;
        let real_work_tree = work_tree.map(paths::real_path);
        Ok(Pin { git_dir: spelled(&real_git_dir)?, work_tree: real_work_tree.as_deref().map(spelled).transpose()?, identity })
    }

    /// Tell whether the pinned git folder is still the one the judgement read.
    pub fn still_holds(&self) -> bool {
        identity(Path::new(&self.git_dir), Follow::NoLinks).is_ok_and(|now| now == self.identity)
    }
}

/// The command line and environment that run a git command on a pinned repository.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pinned {
    pub args: Vec<String>,
    pub environment: Vec<(String, String)>,
}

/// Name a pin's folders before the subcommand, a command that sets up no repository left as typed, none for an unreadable line.
pub fn pinned(args: &[String], pin: Option<&Pin>) -> Option<Pinned> {
    let as_typed = Pinned { args: args.to_vec(), environment: Vec::new() };
    let Some(pin) = pin else { return Some(as_typed) };
    let line = read_git_line(args);
    let Some(at) = line.subcommand else { return line.read.then_some(as_typed) };
    if SETS_UP_NO_REPOSITORY.contains(&args[at].as_str()) {
        return Some(as_typed);
    }
    let mut placed = args[..at].to_vec();
    placed.push(format!("--git-dir={}", pin.git_dir));
    let mut environment = Vec::new();
    match &pin.work_tree {
        Some(work_tree) => placed.push(format!("--work-tree={work_tree}")),
        None => environment.push((NO_IMPLICIT_WORK_TREE.0.to_string(), NO_IMPLICIT_WORK_TREE.1.to_string())),
    }
    placed.extend_from_slice(&args[at..]);
    Some(Pinned { args: placed, environment })
}

/// Spell a real path as text, or say it cannot be named on a git command line.
fn spelled(path: &Path) -> Result<String, String> {
    path.to_str().map(str::to_string).ok_or_else(|| format!("the folder {} cannot be named to git", path.display()))
}
