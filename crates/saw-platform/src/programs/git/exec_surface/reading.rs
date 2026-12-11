//! The reading the reader builds of what git would execute for a working tree, and the surface it
//! gives.

use std::path::{Path, PathBuf};

use super::keys::ExecKey;
use super::places::shown;
use super::surface::{ConfiguredCommand, ExecSurface, Hook, Include};

/// One key set in a configuration file.
#[derive(Debug, Clone)]
pub struct ConfigEntry {
    pub key: String,
    pub value: Option<String>,
    pub source: PathBuf,
}

/// One configured value git executes, or which changes what it executes.
#[derive(Debug, Clone)]
pub struct Command {
    pub entry: ConfigEntry,
    pub rule: &'static ExecKey,
    pub command: Option<String>,
    pub git_dir: PathBuf,
}

/// One file a configuration file pulls in.
#[derive(Debug, Clone)]
pub struct Included {
    pub source: PathBuf,
    pub target: PathBuf,
    pub conditional: bool,
}

/// One file in a hooks folder under a hook's name.
#[derive(Debug, Clone)]
pub struct HookFile {
    pub name: String,
    pub path: PathBuf,
    pub runs: bool,
}

/// The commands, hooks, includes and folders found for one working tree.
#[derive(Debug, Clone, Default)]
pub struct Reading {
    pub work_tree: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub common_dir: Option<PathBuf>,
    pub git_dirs: Vec<PathBuf>,
    pub work_trees: Vec<(PathBuf, PathBuf)>,
    pub commands: Vec<Command>,
    pub includes: Vec<Included>,
    pub hooks: Vec<HookFile>,
    pub unexamined: Vec<String>,
}

impl Reading {
    /// Start a reading. Takes the working tree, its git folder and its common folder. Returns it.
    pub fn new(work_tree: &Path, git_dir: &Path, common_dir: &Path) -> Reading {
        Reading { work_tree: work_tree.into(), git_dir: Some(git_dir.into()), common_dir: Some(common_dir.into()), ..Reading::default() }
    }

    /// Find the working tree recorded for a git folder. Takes the git folder. Returns it, or none.
    pub fn work_tree_for(&self, git_dir: &Path) -> Option<&PathBuf> {
        self.work_trees.iter().find(|(listed, _)| listed == git_dir).map(|(_, tree)| tree)
    }

    /// Record the working tree of a git folder, in place of any recorded before. Takes both.
    pub fn set_work_tree(&mut self, git_dir: &Path, tree: PathBuf) {
        match self.work_trees.iter_mut().find(|(listed, _)| listed == git_dir) {
            Some((_, recorded)) => *recorded = tree,
            None => self.work_trees.push((git_dir.into(), tree)),
        }
    }

    /// Record the working tree of a git folder that has none recorded. Takes both.
    pub fn set_default_work_tree(&mut self, git_dir: &Path, tree: &Path) {
        if self.work_tree_for(git_dir).is_none() {
            self.work_trees.push((git_dir.into(), tree.into()));
        }
    }

    /// Give the surface this reading holds. Returns it.
    pub fn into_surface(self) -> ExecSurface {
        ExecSurface {
            work_tree: shown(&self.work_tree),
            git_dir: self.git_dir.as_deref().map(shown),
            common_dir: self.common_dir.as_deref().map(shown),
            git_dirs: self.git_dirs.iter().map(|path| shown(path)).collect(),
            work_trees: self.work_trees.iter().map(|(git_dir, tree)| (shown(git_dir), shown(tree))).collect(),
            commands: self
                .commands
                .into_iter()
                .map(|found| ConfiguredCommand {
                    key: found.entry.key,
                    value: found.entry.value,
                    source: shown(&found.entry.source),
                    runs: found.rule.runs,
                    fires_on_its_own: found.rule.fires_on_its_own,
                    command: found.command,
                    git_dir: shown(&found.git_dir),
                })
                .collect(),
            hooks: self.hooks.into_iter().map(|hook| Hook { name: hook.name, path: shown(&hook.path), runs: hook.runs }).collect(),
            includes: self.includes.iter().map(|include| Include { source: shown(&include.source), target: shown(&include.target) }).collect(),
            unexamined: self.unexamined,
        }
    }
}
