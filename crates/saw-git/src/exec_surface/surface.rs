//! What git runs for a repository, as read from its configuration and its hook folders.

use std::path::{Path, PathBuf};

/// How git reads the command it runs from a configuration value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// The value is the command line.
    Command,
    /// The value runs a command line when it starts with `!`.
    AfterBang,
    /// The value runs a command line unless it is a boolean word.
    UnlessBoolean,
    /// The value names the folder git runs hooks from.
    HooksDirectory,
    /// The value rewrites a remote address into a command line.
    ExtTransport,
    /// The value is an `ext::` remote address.
    ExtAddress,
    /// The value switches on a transport that runs a command line.
    EnablesTransport,
    /// The value is a program's absolute path.
    AbsolutePath,
}

const NAMES: &[(&str, Runs)] = &[
    ("command", Runs::Command),
    ("after-bang", Runs::AfterBang),
    ("unless-boolean", Runs::UnlessBoolean),
    ("hooks-directory", Runs::HooksDirectory),
    ("ext-transport", Runs::ExtTransport),
    ("ext-address", Runs::ExtAddress),
    ("enables-transport", Runs::EnablesTransport),
    ("absolute-path", Runs::AbsolutePath),
];

impl Runs {
    /// Find the way of running a key list entry names. Takes its name. Returns it, or None for a
    /// name the key list does not use.
    pub fn named(name: &str) -> Option<Runs> {
        NAMES.iter().find(|(listed, _)| *listed == name).map(|(_, runs)| *runs)
    }

    /// Give the name the key list writes this way of running as. Returns it.
    pub fn name(self) -> &'static str {
        NAMES.iter().find(|(_, runs)| *runs == self).map_or("command", |(name, _)| name)
    }
}

/// A configuration key git runs something for, as one file sets it.
#[derive(Debug, Clone)]
pub struct ConfiguredCommand {
    pub key: String,
    pub value: Option<String>,
    pub source: PathBuf,
    pub runs: Runs,
    pub fires_on_its_own: bool,
    pub command: Option<String>,
    pub git_dir: PathBuf,
}

/// A hook script git may run.
#[derive(Debug, Clone)]
pub struct Hook {
    pub name: String,
    pub path: PathBuf,
    pub runs: bool,
}

/// A configuration file another one pulls in.
#[derive(Debug, Clone)]
pub struct Include {
    pub source: PathBuf,
    pub target: PathBuf,
}

/// Everything git runs for one repository, and the folders it reads them from.
#[derive(Debug, Clone, Default)]
pub struct ExecSurface {
    pub work_tree: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub common_dir: Option<PathBuf>,
    pub git_dirs: Vec<PathBuf>,
    pub work_trees: Vec<(PathBuf, PathBuf)>,
    pub commands: Vec<ConfiguredCommand>,
    pub hooks: Vec<Hook>,
    pub includes: Vec<Include>,
    /// The folders git runs hooks from.
    pub run_from: Vec<PathBuf>,
    pub unexamined: Vec<String>,
}

impl ExecSurface {
    /// Find the working tree a git folder runs its commands from. Takes the git folder. Returns it,
    /// the repository's own working tree when the git folder has none listed.
    pub fn work_tree_of(&self, git_dir: &Path) -> &Path {
        self.work_trees.iter().rev().find(|(listed, _)| listed == git_dir).map_or(&self.work_tree, |(_, tree)| tree)
    }
}
