//! Works out the settings and environment that keep a git command from starting a program the
//! folder's own git configuration names. Nothing in the folder is run.

mod exec_keys;
pub mod fingerprint;
mod local_transport;
mod locate;
mod origins;
mod overrides;
mod paths;
mod pin;
mod starts_no_program;
mod surface;

use std::path::{Path, PathBuf};

use crate::command_typing::git_reads as git;
use crate::command_typing::{command_line, typed_command};
use crate::git_dir_pointers::may_be_a_git_directory;

pub use crate::command_typing::Environment;
pub use fingerprint::Fingerprint;
pub use local_transport::{reached_here, Reach, ReachedHere, RepositoryHere};
pub use overrides::{turns_local_transport_off, with_local_transport_off};
pub use paths::{belongs_to_this_user, no_hooks_folder};
pub use pin::{Held, Judged, Judgement, Pin, Place};
pub use starts_no_program::{starts_no_program, starts_no_program_in};
pub(crate) use surface::git_dir_of;

/// Tell whether a folder lies inside a git repository: it or a folder above it, every link
/// followed, holds a `.git` or git could take it for a git directory.
pub fn lies_inside_a_repository(folder: &Path) -> bool {
    paths::real_path(folder).ancestors().any(|at| paths::lexists(&at.join(".git")) || may_be_a_git_directory(at))
}

const SUBCOMMANDS_THAT_REPORT_SETTINGS: [&str; 2] = ["config", "var"];
const HOOKS_KEY: &str = "core.hookspath";
const A_PLAIN_COMMAND: &str = "status";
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
    /// What the judgement read of the repository the command acts on.
    pub judgement: Judgement,
    /// The folder the real git starts in, held from the judgement, none for one not held.
    pub pin: Option<Pin>,
    /// The command line judged, its aliases expanded, which runs in place of the one typed.
    pub line: Option<Vec<String>>,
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
    Ok(fingerprint_pinned(runner, folder, args, environ)?.map(|(found, _)| found))
}

/// Read the same fingerprint with the repository it was read from.
pub fn fingerprint_pinned(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<Option<(Fingerprint, Judged)>, String> {
    let read = fingerprint_with(runner, folder, args, environ);
    match runner.stalled() {
        Some(stalled) => Err(format!("git did not answer: {stalled}")),
        None => read,
    }
}

/// Read the fingerprint `saw govern trust` keeps for the repository a plain git command in a folder
/// finds, None for no repository, or why it cannot be read.
pub fn fingerprint_of_folder(runner: &git::Git, folder: &Path, environ: &Environment) -> Result<Option<Fingerprint>, String> {
    fingerprint(runner, folder, &[A_PLAIN_COMMAND.to_string()], environ)
}

/// Expand a git command line's aliases once, read with the command's own settings and repository, the line as typed when one cannot be read.
pub fn expanded_line(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Vec<String> {
    let Ok(command) = typed_command::read(args, environ) else { return args.to_vec() };
    if let Ok(hooks) = paths::no_hooks_folder(environ) {
        runner.use_no_hooks_folder(&hooks);
    }
    let reading = command_line::read(args, folder, &|at, name| alias_as_run(runner, at, name, &command));
    if reading.readable { reading.line } else { args.to_vec() }
}

/// Read what an alias stands for: the last setting the command gives for it, else its repository's settings.
fn alias_as_run(git: &git::Git, at: &Path, name: &str, command: &typed_command::TypedCommand) -> Option<String> {
    let key = format!("alias.{}", name.to_lowercase());
    if let Some((_, given)) = command.settings.iter().rev().find(|(set, _)| set.to_lowercase() == key) {
        return given.clone().filter(|given| !given.is_empty());
    }
    let found = git.answer(&locate::reading_settings(command, at, &["config", "--get", &key]));
    let found = found.succeeded().map(|found| String::from_utf8_lossy(found).trim_end_matches('\n').to_string());
    found.filter(|found| !found.is_empty())
}

/// Tell whether git, asked from a folder, still finds what the judgement read, no repository included.
pub fn lands_where_judged(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment, judgement: &Judgement) -> bool {
    if *judgement == Judgement::Unread {
        return true;
    }
    let answer = located(runner, folder, args, environ);
    match (answer, judgement) {
        _ if runner.stalled().is_some() => false,
        (Ok(None), Judgement::NoRepository) => true,
        (Ok(Some((found, _))), Judgement::Repository(judged)) => judged.is(&found),
        _ => false,
    }
}

/// Name the repository a git command acts on by its common git directory, every link resolved, none
/// when it acts on none or saw cannot find it.
pub fn repository_of(runner: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Option<PathBuf> {
    let (found, _) = located(runner, folder, args, environ).ok()??;
    Some(paths::real_path(&found.common_dir))
}

fn fingerprint_with(git: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<Option<(Fingerprint, Judged)>, String> {
    let Some((found, command)) = located(git, folder, args, environ)? else { return Ok(None) };
    let judged = Judged::of(&found.git_dir, &found.common_dir, found.top.as_deref())?;
    Ok(Some((fingerprint::read(git, &found, &command, environ)?, judged)))
}

/// Find where the repository a command acts on lies, with the command as typed, none for no repository.
fn located(git: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<Option<(locate::Found, typed_command::TypedCommand)>, String> {
    let located = command_line::read(args, folder, &|_, _| None);
    if !located.readable {
        return Err(format!("this command line cannot be read: {}", located.reason));
    }
    let place: PathBuf = located.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    let command = typed_command::read(args, environ).map_err(|why| format!("this command line cannot be read: {why}"))?;
    git.use_no_hooks_folder(&paths::no_hooks_folder(environ)?);
    Ok(locate::found(git, &place, &command, environ)?.map(|found| (found, command)))
}

fn guard_with(git: &git::Git, folder: &Path, args: &[String], environ: &Environment) -> Result<RunWith, String> {
    let located = command_line::read(args, folder, &|_, _| None);
    if !located.readable {
        return Err(format!("this command line cannot be read: {}", located.reason));
    }
    let place: PathBuf = located.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    let reading = command_line::read(args, folder, &|_, _| None);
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
    if let Some(likely) = surface::likely_git_dir(&place) {
        first.extend(surface::first_reads(&likely, environ));
    }
    git.run_all(&first);
    let found = locate::found(git, &place, &command, environ)?;
    let judgement = match &found {
        Some(found) => Judgement::Repository(Judged::of(&found.git_dir, &found.common_dir, found.top.as_deref())?),
        None => Judgement::NoRepository,
    };
    let listed_at = found.as_ref().map_or_else(|| place.clone(), |found| found.git_dir.clone());
    let (operator, controlled) = operator_entries(git, &listed_at, found.as_ref().and_then(|found| found.top.as_deref())).ok_or_else(|| format!("your own git settings did not load in {}", place.display()))?;
    let mut commands = match &found {
        Some(found) => {
            let read = surface::read(git, &found.git_dir, found.top.as_deref(), environ);
            if let Some(first) = read.unexamined.first() {
                return Err(format!("part of the git settings of {} did not load: {first}", place.display()));
            }
            read.commands
        }
        None => Vec::new(),
    };
    commands.extend(controlled);
    let (mut settings, mut environment) = overrides::decide(&commands, &operator, &hooks, environ)?;
    if reading.readable && reading.subcommand.as_deref() == Some("rev-parse") && reading.rest.iter().any(|arg| arg == "--git-path") {
        settings.retain(|(key, _)| key.to_lowercase() != HOOKS_KEY);
    }
    let (arguments, values) = overrides::arguments(&settings);
    for (name, value) in values {
        overrides::set(&mut environment, &name, &value);
    }
    Ok(RunWith { arguments, settings, environment, judgement, pin: None, line: None })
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
/// what they include, in git's order at a place, and apart the program-running keys among them a
/// file a repository controls gives. None when git could not list them.
fn operator_entries(git: &git::Git, place: &Path, tree: Option<&Path>) -> Option<(Vec<(String, Option<String>)>, Vec<surface::Found>)> {
    let listed = git.answer(&git::Call::settings(Some(place), &["config", "--list", "--show-origin", "--show-scope", "-z"]));
    let listed = String::from_utf8_lossy(listed.succeeded()?).into_owned();
    let fields: Vec<&str> = listed.split('\0').collect();
    let (mut own, mut controlled) = (Vec::new(), Vec::new());
    for triple in fields.chunks_exact(3) {
        let (scope, origin, entry) = (triple[0], triple[1], triple[2]);
        let (key, value) = match entry.split_once('\n') {
            Some((key, value)) => (key, Some(value.to_string())),
            None => (entry, None),
        };
        if !origins::is_operator_scope(scope) || key.is_empty() {
            continue;
        }
        match exec_keys::rule_for(key) {
            Some(rule) if origins::controlled_by_a_repository(scope, origin, place, tree) => controlled.push(surface::Found { rule, key: key.to_string() }),
            _ if origins::controlled_by_a_repository(scope, origin, place, tree) => {}
            _ => own.push((key.to_string(), value)),
        }
    }
    Some((own, controlled))
}
