//! Finds the repository a command acts on, the way git finds it, as saw's `replay.locate` does.

use std::path::{Path, PathBuf};

use super::git::{Call, Git, Kind};
use super::paths;
use super::surface;
use super::typed_command::TypedCommand;
use super::Environment;
use crate::git_dir_pointers::may_be_a_git_directory;
use crate::governed::locate::{lines_of, place as place_named_by};

const PATH_LIST_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };
const NOT_A_REPOSITORY: &str = "the folder is not in a git repository saw can read";
/// The lines git answers for where a repository lies, and for where its working tree lies.
const FOUND_LINES: usize = 6;
const PLACED_LINES: usize = 2;

/// Where the repository a command acts on lies: its git directory, its common directory and the top
/// of the working tree git names for it, also from outside that tree, none without one.
#[derive(Debug, Clone)]
pub struct Found {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub top: Option<PathBuf>,
    /// Whether the command runs inside that working tree.
    pub inside_the_work_tree: bool,
    /// The folder the command runs in.
    pub place: PathBuf,
}

/// Find where the repository a command acts on lies, None for no repository, or the reason the
/// repository it acts on cannot be read.
pub fn found(git: &Git, place: &Path, command: &TypedCommand, environ: &Environment) -> Result<Option<Found>, String> {
    match locate(git, place, command) {
        Ok(found) => {
            let shared = surface::common_dir_of(&found.git_dir, environ);
            if paths::real_path(&shared) != paths::real_path(&found.common_dir) {
                return Err("the command names a common directory of its own".to_string());
            }
            Ok(Some(found))
        }
        Err(why) if command.names_its_repository() || looks_like_a_repository(place) => {
            Err(format!("{}: {why}", place.display()))
        }
        Err(_) => Ok(None),
    }
}

/// Build a read of settings in the command's repository, with the operator's own scopes.
pub fn reading_settings(command: &TypedCommand, place: &Path, args: &[&str]) -> Call {
    Call { kind: Kind::ReadsSettings, ..asking(command, place, args) }
}

fn asking(command: &TypedCommand, place: &Path, args: &[&str]) -> Call {
    let mut options: Vec<String> = Vec::new();
    for (key, value) in &command.settings {
        if let Some(value) = value.as_ref().filter(|_| matches!(key.to_lowercase().as_str(), "core.worktree" | "core.bare")) {
            options.push("-c".into());
            options.push(format!("{key}={value}"));
        }
    }
    options.extend(command.location_options());
    let asked = args.iter().map(|arg| arg.to_string()).collect();
    Call { place: Some(place.to_path_buf()), location_options: options, args: asked, kind: Kind::ReadsTheRepository, named: command.locations.clone() }
}

/// Ask git for the git directory and common directory of the command's repository, or why git
/// cannot find one.
fn locate(git: &Git, place: &Path, command: &TypedCommand) -> Result<Found, &'static str> {
    let [inside_a_tree, found, placed] = reads(place, command);
    let together_lines = git.answer(&inside_a_tree).succeeded().map(lines_of);
    let (lines, top) = if let Some(together_lines) = together_lines.filter(|lines| lines.len() == FOUND_LINES + PLACED_LINES) {
        (together_lines[..FOUND_LINES].to_vec(), together_lines[FOUND_LINES].clone())
    } else {
        git.run_all(&[found.clone(), placed.clone()]);
        let lines = git.answer(&found).succeeded().map(lines_of).unwrap_or_default();
        if lines.len() != FOUND_LINES {
            return Err(NOT_A_REPOSITORY);
        }
        let top = match git.answer(&placed).succeeded().map(lines_of) {
            Some(placed) if placed.len() == PLACED_LINES => placed[0].clone(),
            Some(_) => return Err(NOT_A_REPOSITORY),
            None => Vec::new(),
        };
        (lines, top)
    };
    let inside_the_work_tree = lines[2] == b"true";
    if inside_the_work_tree && top.is_empty() {
        return Err(NOT_A_REPOSITORY);
    }
    let alternates = command.locations.iter().find(|(name, _)| name == "GIT_ALTERNATE_OBJECT_DIRECTORIES").map(|(_, value)| value.as_str()).unwrap_or("");
    if alternates.split(PATH_LIST_SEPARATOR).filter(|entry| !entry.is_empty()).any(|entry| !Path::new(entry).is_absolute()) {
        return Err("the object directories the command names cannot be read");
    }
    let named = |line: &[u8]| place_named_by(line).ok_or(NOT_A_REPOSITORY);
    let top = if top.is_empty() { None } else { Some(named(&top)?) };
    Ok(Found { git_dir: named(&lines[0])?, common_dir: named(&lines[1])?, top, inside_the_work_tree, place: place.to_path_buf() })
}

/// List the reads that find the command's repository: one that answers all at once inside a working
/// tree, and the two that answer outside one.
pub fn reads(place: &Path, command: &TypedCommand) -> [Call; 3] {
    const FOUND: [&str; 10] = ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir",
        "--is-inside-work-tree", "--show-object-format", "--git-path", "index", "--git-path", "objects"];
    let together: Vec<&str> = FOUND.iter().copied().chain(["--show-toplevel", "--show-prefix"]).collect();
    [asking(command, place, &together), asking(command, place, &FOUND), asking(command, place, &["rev-parse", "--show-toplevel", "--show-prefix"])]
}

/// Whether git could find a repository at or above a folder.
fn looks_like_a_repository(place: &Path) -> bool {
    let resolved = paths::real_path(place);
    std::iter::once(place).chain(resolved.ancestors().skip(1)).any(|at| paths::lexists(&at.join(".git")) || may_be_a_git_directory(at))
}
