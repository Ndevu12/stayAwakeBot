//! Reads every program-running entry of a repository's own configuration from its git directory:
//! its settings and their includes, every view of it, and its submodules at any depth, never run.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use super::exec_keys::{rule_for, ExecKey, Runs};
use super::git::{Call, Git};
use super::paths::{self, file_identity, Identity};
use super::Environment;
use crate::git_dir_pointers::gitfile_target_as_git_reads;

mod config_files;
mod repositories;

pub use repositories::reaches_another_repository;
mod views;

const MAX_INCLUDE_DEPTH: usize = 10;
const MAX_GIT_DIRS: usize = 256;
const MAX_CONFIG_BYTES: u64 = 4 << 20;
const EXPANDED_BY_GIT: [&str; 2] = ["%(", ":("];
const REPOSITORY_SCOPES: [&[u8]; 2] = [b"local", b"worktree"];

/// One key set in a configuration file.
#[derive(Debug, Clone)]
struct Entry {
    key: String,
    value: Option<OsString>,
    source: PathBuf,
}

/// One program-running entry the folder's settings hold: its rule and its key in git's listing.
#[derive(Debug, Clone)]
pub struct Found {
    pub rule: &'static ExecKey,
    pub key: String,
}

/// What git reports it reads for one repository view.
struct Reported {
    files: Vec<PathBuf>,
    /// The keys git itself read for the repository, from every file it read.
    keys: Vec<String>,
    hooks_paths: Vec<OsString>,
    toplevel: Option<PathBuf>,
    git_runs_here: bool,
}

type ConfigFile = (Vec<(String, Option<OsString>)>, Option<String>);

/// The reading of one repository and everything it reaches.
pub struct Surface<'a> {
    git: &'a Git,
    environ: &'a Environment,
    pub commands: Vec<Found>,
    pub unexamined: Vec<String>,
    git_dirs: Vec<PathBuf>,
    work_trees: HashMap<PathBuf, PathBuf>,
    /// Every view read past the one a command runs in: its git directory and its working tree.
    views: Vec<(PathBuf, PathBuf)>,
    files_read: HashMap<PathBuf, ConfigFile>,
}

#[derive(Default)]
struct Collected {
    files: HashSet<Identity>,
    hook_dirs: HashSet<(Identity, bool)>,
}

/// Read what git would run for the repository at a git directory and the top of the working tree git
/// names for it, with what could not be read in `unexamined`.
pub fn read<'a>(git: &'a Git, git_dir: &Path, top: Option<&Path>, environ: &'a Environment) -> Surface<'a> {
    let mut surface = Surface::new(git, environ);
    let common_dir = common_dir_of(git_dir, environ);
    if !git_dir.is_dir() {
        surface.unexamined.push(format!("{}: not a directory", git_dir.display()));
        return surface;
    }
    surface.git_dirs.push(git_dir.to_path_buf());
    if common_dir != git_dir {
        surface.git_dirs.push(common_dir.clone());
    }
    let tree = top.map_or_else(|| git_dir.to_path_buf(), Path::to_path_buf);
    let mut pending = surface.read_repository(Some(tree), git_dir, false);
    while !pending.is_empty() {
        let (module, module_tree) = pending.remove(0);
        if surface.git_dirs.iter().any(|seen| file_identity(seen) == file_identity(&module)) {
            continue;
        }
        if let Some(tree) = &module_tree {
            surface.work_trees.entry(module.clone()).or_insert_with(|| tree.clone());
        }
        if surface.git_dirs.len() >= MAX_GIT_DIRS {
            surface.unexamined.push(format!("{}: more than {MAX_GIT_DIRS} repositories", module.display()));
            break;
        }
        surface.git_dirs.push(module.clone());
        let nested = surface.read_repository(module_tree, &module, true);
        pending.extend(nested);
    }
    surface
}

fn file_reads(files: &[PathBuf]) -> Vec<Call> {
    files
        .iter()
        .filter(|path| paths::is_regular_file(path))
        .map(|path| Call::settings_file(path))
        .collect()
}

/// List the reads the reading of a repository starts with.
pub fn first_reads(git_dir: &Path, environ: &Environment) -> Vec<Call> {
    let common_dir = common_dir_of(git_dir, environ);
    let mut reads = file_reads(&[common_dir.join("config"), common_dir.join("config.worktree"), git_dir.join("config.worktree")]);
    reads.push(Call::repository(git_dir, &["rev-parse", "--is-bare-repository"]));
    reads.push(Call::settings(Some(git_dir), &["config", "--list", "--show-origin", "--show-scope", "-z"]));
    reads
}

/// The git directory git most likely finds for a folder: the first `.git` at or above it. Returns
/// it, or None when there is none.
pub fn likely_git_dir(place: &Path) -> Option<PathBuf> {
    paths::real_path(place).ancestors().find_map(git_dir_of)
}

/// Split `git config --list -z` output into keys and values, None for a bare key.
fn split_entries(listed: &[u8]) -> Vec<(String, Option<OsString>)> {
    listed
        .split(|byte| *byte == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| {
            let (key, value) = match chunk.iter().position(|byte| *byte == b'\n') {
                Some(end) => (&chunk[..end], Some(paths::as_written(&chunk[end + 1..]))),
                None => (chunk, None),
            };
            (String::from_utf8_lossy(key).into_owned(), value)
        })
        .collect()
}

/// Tell whether git expands a path itself, in a way only git can follow.
fn expanded_by_git(value: &OsStr) -> bool {
    EXPANDED_BY_GIT.iter().any(|prefix| value.as_encoded_bytes().starts_with(prefix.as_bytes()))
}

/// Tell whether a path is one each process sees as its own, or leads there through a link.
#[cfg(unix)]
fn reaches_a_per_process_path(path: &Path) -> bool {
    crate::settled_paths::per_process_path_reached(path).is_some()
}

/// Tell whether a path is one each process sees as its own.
#[cfg(not(unix))]
fn reaches_a_per_process_path(path: &Path) -> bool {
    crate::settled_paths::names_per_process_path(path)
}

fn is_include(key: &str) -> bool {
    let lowered = key.to_lowercase();
    lowered == "include.path" || (lowered.starts_with("includeif.") && lowered.ends_with(".path"))
}

fn last(entries: &[Entry], key: &str) -> Option<OsString> {
    entries.iter().rev().find(|entry| entry.key.to_lowercase() == key && entry.value.as_deref().is_some_and(|v| !v.is_empty()))
        .and_then(|entry| entry.value.clone())
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() { paths::normalize(path) } else { paths::normalize(&std::env::current_dir().unwrap_or_default().join(path)) }
}

/// Find the git directory of a working tree, a `.git` file read the way git reads it.
pub(crate) fn git_dir_of(tree: &Path) -> Option<PathBuf> {
    let dot_git = tree.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if paths::lexists(&dot_git) { gitfile_target_as_git_reads(&dot_git) } else { None }
}

/// Find where a git directory keeps what its worktrees share.
pub fn common_dir_of(git_dir: &Path, environ: &Environment) -> PathBuf {
    match paths::read_pointer(&git_dir.join("commondir")) {
        Some(named) => paths::resolve(git_dir, &named, environ),
        None => git_dir.to_path_buf(),
    }
}
