//! Reads the fingerprint of the repository a command acts on and of every repository the guard's
//! reading reaches from it: its submodules at any depth and those its git directory stores.

use std::cell::Cell;
use std::path::Path;

use super::super::git::{Call, Git};
use super::super::locate::{self, Found};
use super::super::surface;
use super::super::typed_command::TypedCommand;
use super::super::paths;
use super::{hooks_run_from, repository, Environment, Fingerprint, REACHED};

const LISTING: [&str; 5] = ["config", "--list", "--show-scope", "--show-origin", "-z"];
const HOOKS_FOLDER: [&str; 4] = ["rev-parse", "--path-format=absolute", "--git-path", "hooks"];

/// Read the fingerprint of the programs the repository a command acts on starts, with those of every
/// repository the guard's reading reaches from it, or say why saw cannot read one exactly.
pub fn read(git: &Git, found: &Found, command: &TypedCommand, environ: &Environment) -> Result<Fingerprint, String> {
    let budget = Cell::new(0);
    let own = [locate::reading_settings(command, &found.place, &LISTING), locate::reading_settings(command, &found.place, &HOOKS_FOLDER)];
    let read = one_repository(git, &own, found, &budget, environ)?;
    let mut entries = read.entries;
    let walked = surface::read(git, &found.git_dir, found.top.as_deref(), environ);
    if let Some(first) = walked.unexamined.first() {
        return Err(format!("part of the git settings of {} did not load: {first}", found.place.display()));
    }
    for (git_dir, place) in walked.reached() {
        let reads = [Call::settings(Some(&place), &LISTING), Call::settings(Some(&place), &HOOKS_FOLDER)];
        let theirs = one_repository(git, &reads, &reached_repository(&git_dir, &place, environ), &budget, environ)?;
        if theirs.entries.is_empty() {
            continue;
        }
        let named_by = vec![REACHED.to_string(), exact_name(&git_dir)?, exact_name(&place)?];
        entries.extend(theirs.entries.into_iter().map(|entry| [named_by.clone(), entry].concat()));
    }
    entries.sort();
    entries.dedup();
    let covers_the_hooks_git_runs = hooks_run_from::covers_the_hooks_git_runs(read.hooks_path.as_deref(), found, environ);
    let folder = found.top.clone().unwrap_or_else(|| found.git_dir.clone());
    Ok(Fingerprint { repository: paths::real_path(&found.common_dir), folder, entries, covers_the_hooks_git_runs })
}

/// Name a folder by its real path, or say why that name is not exact.
fn exact_name(folder: &Path) -> Result<String, String> {
    let real = paths::real_path(folder);
    real.to_str().map(String::from).ok_or_else(|| format!("the name of the folder {} is not valid text", real.display()))
}

/// Read one repository's entries through its listing and its hooks folder read, or say why not.
fn one_repository(git: &Git, reads: &[Call; 2], found: &Found, budget: &Cell<usize>, environ: &Environment) -> Result<repository::Read, String> {
    git.run_all(reads);
    let listed = git.answer(&reads[0]);
    let listing = listed.succeeded().ok_or_else(|| format!("the git settings of {} did not load", found.place.display()))?;
    let hooks_folder = repository::hooks_folder_named(git.answer(&reads[1]).succeeded())?;
    repository::read(listing, &hooks_folder, found, budget, environ)
}

/// Describe where a repository reached lies: its git directory and the folder git runs in for it.
fn reached_repository(git_dir: &Path, place: &Path, environ: &Environment) -> Found {
    let top = (place != git_dir).then(|| place.to_path_buf());
    let common_dir = surface::common_dir_of(git_dir, environ);
    Found { git_dir: git_dir.to_path_buf(), common_dir, inside_the_work_tree: top.is_some(), top, place: place.to_path_buf() }
}
