//! Works out the settings and environment that keep a git command from starting a program the
//! folder's own git configuration names. Nothing in the folder is run.

mod exec_keys;
pub mod fingerprint;
mod locate;
mod overrides;
mod paths;
mod starts_no_program;
mod surface;

use std::path::{Path, PathBuf};

use crate::command_typing::git_reads as git;
use crate::command_typing::{command_line, typed_command};

pub use crate::command_typing::Environment;
pub use fingerprint::Fingerprint;
pub use paths::{belongs_to_this_user, no_hooks_folder};
pub use starts_no_program::starts_no_program;

/// Tell whether a folder lies inside a git repository: it or a folder above it, every link
/// followed, holds a `.git` or is a git directory.
pub fn lies_inside_a_repository(folder: &Path) -> bool {
    paths::real_path(folder).ancestors().any(|at| paths::lexists(&at.join(".git")) || surface::is_git_directory(at))
}

const SUBCOMMANDS_THAT_REPORT_SETTINGS: [&str; 2] = ["config", "var"];
const HOOKS_KEY: &str = "core.hookspath";
const BLOB_OPTION: &str = "--blob";
const SHORTEST_BLOB_SPELLING: usize = 3;
const END_OF_OPTIONS: [&str; 2] = ["--", "--end-of-options"];

/// How to run one command: git's own options to put before its arguments, the settings they give
/// in order, and the environment variables to set.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunWith {
    pub arguments: Vec<String>,
    pub settings: Vec<(String, String)>,
    pub environment: Vec<(String, String)>,
}

/// Work out the settings and environment that keep a git command run in a folder from starting
/// anything the folder's own configuration names, or why saw cannot vouch for running it.
pub fn guard(folder: &Path, args: &[String], environ: &Environment, git_environment: &Environment) -> Result<RunWith, String> {
    guard_by(&git::Git::new(git_environment), folder, args, environ)
}

/// Work out the same settings and environment, asking the git a runner names.
pub fn guard_by(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<RunWith, String> {
    let answer = guard_with(runner, folder, args, environ);
    match runner.stalled() {
        Some(stalled) if answer.is_ok() => Err(format!("git did not answer: {stalled}")),
        _ => answer,
    }
}

/// Read the fingerprint of the programs the own settings of the repository a git command acts on
/// start, None when it acts on no repository, or why it cannot be read.
pub fn fingerprint(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<Option<Fingerprint>, String> {
    let read = fingerprint_with(runner, folder, args, environ);
    match runner.stalled() {
        Some(stalled) => Err(format!("git did not answer: {stalled}")),
        None => read,
    }
}

fn fingerprint_with(git: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<Option<Fingerprint>, String> {
    let located = command_line::read(args, folder, &|_, _| None);
    if !located.readable {
        return Err(format!("this command line cannot be read: {}", located.reason));
    }
    let place: PathBuf = located.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    let command = typed_command::read(args, environ).map_err(|why| format!("this command line cannot be read: {why}"))?;
    git.use_no_hooks_folder(&paths::no_hooks_folder(environ)?);
    let Some(found) = locate::found(git, &place, &command, environ)? else { return Ok(None) };
    let listed = git.answer(&locate::reading_settings(&command, &place, &["config", "--list", "--show-scope", "-z"]));
    let listing = listed.succeeded().ok_or_else(|| format!("the git settings of {} did not load", place.display()))?;
    fingerprint::from_listing(listing, &found, environ).map(Some)
}

fn guard_with(git: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<RunWith, String> {
    let located = command_line::read(args, folder, &|_, _| None);
    if !located.readable {
        return Err(format!("this command line cannot be read: {}", located.reason));
    }
    let place: PathBuf = located.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    let reading = command_line::read(args, folder, &|at, name| command_line::configured_alias(git, at, name));
    if reading.readable && reports_settings(reading.subcommand.as_deref(), &reading.rest) {
        return Ok(RunWith::default());
    }
    let command = match typed_command::read(args, environ) {
        Ok(command) => command,
        Err(_) if matches!(located.subcommand.as_deref(), None | Some("version")) => return Ok(RunWith::default()),
        Err(why) => return Err(format!("this command line cannot be read: {why}")),
    };
    let hooks = paths::no_hooks_folder(environ)?;
    git.use_no_hooks_folder(&hooks);
    let mut first: Vec<git::Call> = locate::reads(&place, &command)[..1].to_vec();
    if let Some(likely) = surface::likely_git_dir(&place, environ) {
        first.extend(surface::first_reads(&likely, environ));
    }
    git.run_all(&first);
    let git_dir = locate::repository(git, &place, &command, environ)?;
    let listed_at = git_dir.clone().unwrap_or_else(|| place.clone());
    let operator = operator_entries(git, &listed_at).ok_or_else(|| format!("your own git settings did not load in {}", place.display()))?;
    let commands = match &git_dir {
        Some(git_dir) => {
            let read = surface::read(git, git_dir, environ);
            if let Some(first) = read.unexamined.first() {
                return Err(format!("part of the git settings of {} did not load: {first}", place.display()));
            }
            read.commands
        }
        None => Vec::new(),
    };
    let (mut settings, mut environment) = overrides::decide(&commands, &operator, &hooks, environ)?;
    if reading.readable && reading.subcommand.as_deref() == Some("rev-parse") && reading.rest.iter().any(|arg| arg == "--git-path") {
        settings.retain(|(key, _)| key.to_lowercase() != HOOKS_KEY);
    }
    let (arguments, values) = overrides::arguments(&settings);
    for (name, value) in values {
        overrides::set(&mut environment, &name, &value);
    }
    Ok(RunWith { arguments, settings, environment })
}


/// Whether a command only reads or writes settings: it runs no program and reports what the
/// settings say, and names no blob to read them from.
fn reports_settings(subcommand: Option<&str>, rest: &[String]) -> bool {
    let Some(subcommand) = subcommand.filter(|sub| SUBCOMMANDS_THAT_REPORT_SETTINGS.contains(sub)) else { return false };
    let edits = rest.iter().any(|arg| arg == "-e" || arg == "--edit");
    let first_word = rest.iter().find(|arg| !arg.starts_with('-'));
    let config = subcommand == "config";
    !(edits || (config && first_word.is_some_and(|word| word == "edit")) || (config && names_a_blob(rest)))
}

/// Tell whether the arguments after `config` name a blob to read settings from: `--blob`, or a
/// leading part of it over three characters, before `--` or `--end-of-options`.
fn names_a_blob(rest: &[String]) -> bool {
    rest.iter().take_while(|arg| !END_OF_OPTIONS.contains(&arg.as_str())).any(|arg| {
        let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        name.len() > SHORTEST_BLOB_SPELLING && BLOB_OPTION.starts_with(name)
    })
}

/// List each key and value (None for a bare key) of the operator's system and global scopes and
/// what they include, in git's order at a place. None when git could not list them.
fn operator_entries(git: &git::Git, place: &Path) -> Option<Vec<(String, Option<String>)>> {
    let listed = git.answer(&git::Call::settings(Some(place), &["config", "--list", "--show-origin", "--show-scope", "-z"]));
    let listed = String::from_utf8_lossy(listed.succeeded()?).into_owned();
    let fields: Vec<&str> = listed.split('\0').collect();
    let mut found = Vec::new();
    for triple in fields.chunks_exact(3) {
        let (scope, entry) = (triple[0], triple[2]);
        let (key, value) = match entry.split_once('\n') {
            Some((key, value)) => (key, Some(value.to_string())),
            None => (entry, None),
        };
        if matches!(scope, "system" | "global") && !key.is_empty() {
            found.push((key.to_string(), value));
        }
    }
    Some(found)
}
