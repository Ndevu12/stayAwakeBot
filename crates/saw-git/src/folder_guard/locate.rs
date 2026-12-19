//! Finds the repository a command acts on, the way git finds it, as saw's `replay.locate` does.

use std::path::{Path, PathBuf};

use super::git::{Call, Git, Kind};
use super::paths;
use super::surface;
use super::typed_command::TypedCommand;
use super::Environment;

const PATH_LIST_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };
const NOT_A_REPOSITORY: &str = "the folder is not in a git repository saw can read";

/// Find the git directory a command acts on, None for no repository, or the reason the repository
/// it acts on cannot be read.
pub fn repository(git: &Git, place: &Path, command: &TypedCommand, environ: &Environment) -> Result<Option<PathBuf>, String> {
    Ok(found(git, place, command, environ)?.map(|found| found.git_dir))
}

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
    let together = git.answer(&inside_a_tree);
    let together_lines = split_lines(&together.text());
    let (lines, top) = if together.succeeded().is_some() && together_lines.len() >= 7 {
        (together_lines[..6].to_vec(), together_lines[6].clone())
    } else {
        git.run_all(&[found.clone(), placed.clone()]);
        let found = git.answer(&found);
        let lines = split_lines(&found.text());
        if found.succeeded().is_none() || lines.len() != 6 {
            return Err(NOT_A_REPOSITORY);
        }
        let placed = git.answer(&placed);
        (lines, if placed.succeeded().is_some() { split_lines(&placed.text()).into_iter().next().unwrap_or_default() } else { String::new() })
    };
    if lines[2] == "true" && top.is_empty() {
        return Err(NOT_A_REPOSITORY);
    }
    let alternates = command.locations.iter().find(|(name, _)| name == "GIT_ALTERNATE_OBJECT_DIRECTORIES").map(|(_, value)| value.as_str()).unwrap_or("");
    if alternates.split(PATH_LIST_SEPARATOR).filter(|entry| !entry.is_empty()).any(|entry| !Path::new(entry).is_absolute()) {
        return Err("the object directories the command names cannot be read");
    }
    let top = (!top.is_empty()).then(|| PathBuf::from(&top));
    let inside_the_work_tree = lines[2] == "true";
    Ok(Found { git_dir: PathBuf::from(&lines[0]), common_dir: PathBuf::from(&lines[1]), top, inside_the_work_tree, place: place.to_path_buf() })
}

/// List the reads that find the command's repository: one that answers all at once inside a working
/// tree, and the two that answer outside one.
pub fn reads(place: &Path, command: &TypedCommand) -> [Call; 3] {
    const FOUND: [&str; 10] = ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir",
        "--is-inside-work-tree", "--show-object-format", "--git-path", "index", "--git-path", "objects"];
    let together: Vec<&str> = FOUND.iter().copied().chain(["--show-toplevel", "--show-prefix"]).collect();
    [asking(command, place, &together), asking(command, place, &FOUND), asking(command, place, &["rev-parse", "--show-toplevel", "--show-prefix"])]
}

/// Split text into lines at each `\n`, `\r\n` and `\r`.
pub fn split_lines(text: &str) -> Vec<String> {
    text.replace("\r\n", "\n").replace('\r', "\n").split_terminator('\n').map(str::to_string).collect()
}

/// Whether git could find a repository at or above a folder.
fn looks_like_a_repository(place: &Path) -> bool {
    let resolved = paths::real_path(place);
    std::iter::once(place).chain(resolved.ancestors().skip(1)).any(|at| paths::lexists(&at.join(".git")) || surface::is_git_directory(at))
}
