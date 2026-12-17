//! Reads every program-running entry of a repository's own configuration from its git directory:
//! its settings and their includes, every view of it, and its submodules at any depth, never run.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::exec_keys::{rule_for, ExecKey, Runs};
use super::git::{Call, Git};
use super::paths::{self, file_identity, Identity};
use super::Environment;

mod config_files;
mod repositories;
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
    value: Option<String>,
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
    hooks_paths: Vec<String>,
    toplevel: Option<PathBuf>,
    git_runs_here: bool,
}

type ConfigFile = (Vec<(String, Option<String>)>, Option<String>);

/// The reading of one repository and everything it reaches.
pub struct Surface<'a> {
    git: &'a Git,
    environ: &'a Environment,
    pub commands: Vec<Found>,
    pub unexamined: Vec<String>,
    git_dirs: Vec<PathBuf>,
    work_trees: HashMap<PathBuf, PathBuf>,
    files_read: HashMap<PathBuf, ConfigFile>,
}

#[derive(Default)]
struct Collected {
    files: HashSet<Identity>,
    hook_dirs: HashSet<(Identity, bool)>,
}

/// Read what git would run for the repository at a git directory, with what could not be read in
/// `unexamined`.
pub fn read<'a>(git: &'a Git, git_dir: &Path, environ: &'a Environment) -> Surface<'a> {
    let mut surface = Surface { git, environ, commands: Vec::new(), unexamined: Vec::new(), git_dirs: Vec::new(),
        work_trees: HashMap::new(), files_read: HashMap::new() };
    let common_dir = common_dir_of(git_dir, environ);
    if !git_dir.is_dir() {
        surface.unexamined.push(format!("{}: not a directory", git_dir.display()));
        return surface;
    }
    surface.git_dirs.push(git_dir.to_path_buf());
    if common_dir != git_dir {
        surface.git_dirs.push(common_dir.clone());
    }
    let mut pending = surface.read_repository(Some(git_dir.to_path_buf()), git_dir, false);
    while !pending.is_empty() {
        let (module, module_tree) = pending.remove(0);
        if surface.git_dirs.contains(&module) {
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
        .map(|path| {
            let shown = path.display().to_string();
            Call::settings(None, &["config", "--file", &shown, "--no-includes", "--list", "-z"])
        })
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
pub fn likely_git_dir(place: &Path, environ: &Environment) -> Option<PathBuf> {
    paths::real_path(place).ancestors().find_map(|at| git_dir_of(at, environ))
}

/// Split `git config --list -z` output into keys and values, None for a bare key.
pub fn split_entries(listed: &[u8]) -> Vec<(String, Option<String>)> {
    String::from_utf8_lossy(listed)
        .split('\0')
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| match chunk.split_once('\n') {
            Some((key, value)) => (key.to_string(), Some(value.to_string())),
            None => (chunk.to_string(), None),
        })
        .collect()
}

fn is_include(key: &str) -> bool {
    let lowered = key.to_lowercase();
    lowered == "include.path" || (lowered.starts_with("includeif.") && lowered.ends_with(".path"))
}

fn last(entries: &[Entry], key: &str) -> Option<String> {
    entries.iter().rev().find(|entry| entry.key.to_lowercase() == key && entry.value.as_deref().is_some_and(|v| !v.is_empty()))
        .and_then(|entry| entry.value.clone())
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() { paths::normalize(path) } else { paths::normalize(&std::env::current_dir().unwrap_or_default().join(path)) }
}

/// Follow a `gitdir:` pointer file to the directory it names, or None.
fn pointer(dot_git: &Path, environ: &Environment) -> Option<PathBuf> {
    let text = paths::read_regular_text(dot_git)?;
    let target = text.strip_prefix("gitdir:")?.trim();
    (!target.is_empty()).then(|| paths::resolve(dot_git.parent().unwrap_or(Path::new("")), target, environ))
}

/// Find the git directory of a working tree.
fn git_dir_of(tree: &Path, environ: &Environment) -> Option<PathBuf> {
    let dot_git = tree.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if paths::lexists(&dot_git) { pointer(&dot_git, environ) } else { None }
}

/// Find where a git directory keeps what its worktrees share.
pub fn common_dir_of(git_dir: &Path, environ: &Environment) -> PathBuf {
    match paths::read_regular_text(&git_dir.join("commondir")).map(|text| text.trim().to_string()).filter(|text| !text.is_empty()) {
        Some(text) => paths::resolve(git_dir, &text, environ),
        None => git_dir.to_path_buf(),
    }
}

/// Tell whether a path is a git directory: it holds a HEAD git accepts, and an objects and a refs
/// directory.
pub fn is_git_directory(path: &Path) -> bool {
    let common = if paths::lexists(&path.join("commondir")) { followed(&path.join("commondir")) } else { Some(path.to_path_buf()) };
    common.is_some_and(|common| valid_head(&path.join("HEAD")) && common.join("objects").is_dir() && common.join("refs").is_dir())
}

fn followed(pointer: &Path) -> Option<PathBuf> {
    let text = paths::read_regular_text(pointer)?;
    let value = text.trim();
    (!value.is_empty()).then(|| paths::real_path(&pointer.parent().unwrap_or(Path::new("")).join(value)))
}

fn valid_head(head: &Path) -> bool {
    if paths::is_symlink(head) {
        return fs::read_link(head).is_ok_and(|target| target.to_string_lossy().starts_with("refs/"));
    }
    let Some(text) = paths::read_regular_text(head) else { return false };
    if let Some(rest) = text.strip_prefix("ref:") {
        return rest.trim_start().starts_with("refs/");
    }
    let word = text.split_whitespace().next().unwrap_or("");
    matches!(word.len(), 40 | 64) && word.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
