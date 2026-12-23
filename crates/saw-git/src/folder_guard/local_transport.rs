//! Finds the repositories on this machine a git push reaches through git's local transport, entered
//! the way git enters each, whose own programs git starts there. Nothing is run.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::git::Git;
use super::starts_no_program::names_a_repository_or_settings;
use super::{paths, surface, Environment};
use crate::command_typing::command_line::{self, configured_alias};
use crate::command_typing::destinations::{destinations, is_network_address, path_in_address};
use crate::command_typing::git_reads::{AnswersReads, Call};
use crate::command_typing::subcommand_options::{resolve, Resolved};
use crate::command_typing::tables::table;
use crate::command_typing::typed_command;
use crate::git_dir_pointers::{finds_nothing, gitfile_target_as_git_reads, is_git_directory, may_be_a_git_directory};
use saw_platform::files::path_of_bytes;

const ENTERED_AS: [&str; 4] = ["/.git", "", ".git/.git", ".git"];
const NAME_NOT_READ: &str = "the folder's name cannot be read";
const ENTERED_BELOW_A_FOLDER: [&str; 2] = ["/.git", ".git/.git"];
const GITFILE_START: &[u8] = b"gitdir:";
const PUSH_RECURSION: &str = r"^(push\.recursesubmodules|submodule\.recurse)$";
const PUSHES_NO_SUBMODULE: [&str; 5] = ["check", "no", "false", "off", "0"];
const NO_MATCH: i32 = 1;
const REACHES_UNNAMED: &str = "the command may reach a repository on this machine it does not name";
const PUSHES_SUBMODULES: &str = "the push may push submodules to repositories it does not name";
const GIVES_ITS_OWN_SETTINGS: &str = "the command gives its own repository or settings for where it goes";
const UNLISTED_OPTION: &str = "the command has an option git does not list";
const NOT_NAMED: &str = "git does not name the repository the command reaches";

/// The repositories on this machine a command pushes into through git's local transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachedHere {
    /// It reaches these, none when it reaches no repository here.
    Repositories(Vec<RepositoryHere>),
    /// saw cannot tell which it reaches, and why.
    Unknown(String),
}

/// One repository on this machine a command reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryHere {
    /// The folder `saw govern trust --repo` names it by.
    pub folder: PathBuf,
    /// Its common git directory, every link resolved.
    pub common_dir: PathBuf,
}

/// Find the repositories on this machine a git command run in a folder pushes into through git's local
/// transport, by the addresses git names for them.
pub fn reached_here(git: &Git, folder: &Path, args: &[String], environ: &Environment) -> ReachedHere {
    let reading = command_line::read(args, folder, &|at, name| configured_alias(git, at, name));
    if !reading.readable {
        return ReachedHere::Unknown(reading.reason);
    }
    let Some(sub) = reading.subcommand.as_deref() else { return ReachedHere::Repositories(Vec::new()) };
    let rest: Vec<&str> = reading.rest.iter().map(String::as_str).collect();
    let resolved = resolve(sub, &rest);
    if reaches_unnamed(sub, &rest, resolved.as_ref()) {
        return unknown(REACHES_UNNAMED);
    }
    if !table("subcommands_that_push_into_the_repository_they_name").contains(&sub) {
        return ReachedHere::Repositories(Vec::new());
    }
    if gives_its_own_settings(args, environ) {
        return unknown(GIVES_ITS_OWN_SETTINGS);
    }
    let Some(resolved) = resolved else { return unknown(UNLISTED_OPTION) };
    let target = reading.folder.unwrap_or_else(|| folder.to_path_buf());
    let Some(addresses) = destinations(sub, &resolved, &target, git) else { return unknown(NOT_NAMED) };
    if may_push_submodules(git, &target) {
        return unknown(PUSHES_SUBMODULES);
    }
    let mut reached = Vec::new();
    for path in addresses.iter().filter(|address| !is_network_address(address)).filter_map(|address| path_in_address(address)) {
        match entered(&place_named(&target, path, environ), environ) {
            Ok(Some(one)) if !reached.contains(&one) => reached.push(one),
            Ok(_) => {}
            Err(why) => return ReachedHere::Unknown(why),
        }
    }
    ReachedHere::Repositories(reached)
}

fn unknown(why: &str) -> ReachedHere {
    ReachedHere::Unknown(why.to_string())
}

/// Tell whether a command may start the programs of a repository it does not name: a subcommand, or a
/// word or option after it, the shipped table lists.
fn reaches_unnamed(sub: &str, rest: &[&str], resolved: Option<&Resolved>) -> bool {
    let options = resolved.map(|resolved| resolved.options.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>()).unwrap_or_default();
    table("commands_that_may_start_an_unnamed_repositorys_programs").iter().any(|listed| match listed.split_once(' ') {
        None => *listed == sub,
        Some((listed_sub, token)) => {
            let given = |arg: &&str| *arg == token || arg.strip_prefix(token).is_some_and(|after| after.starts_with('='));
            listed_sub == sub && (rest.iter().any(|arg| given(arg)) || options.iter().any(|name| given(name)))
        }
    })
}

/// Tell whether the settings of the folder a push acts on may push its submodules too, or git did not
/// answer.
fn may_push_submodules(git: &Git, target: &Path) -> bool {
    let answer = git.answer_read(&Call::repository(target, &["config", "--get-regexp", PUSH_RECURSION]));
    match answer.succeeded() {
        Some(listed) => String::from_utf8_lossy(listed).lines().any(|line| {
            let value = line.split_once(' ').map_or("", |(_, value)| value).trim().to_lowercase();
            !PUSHES_NO_SUBMODULE.contains(&value.as_str())
        }),
        None => answer.code != Some(NO_MATCH),
    }
}

/// Tell whether the command line or its environment gives a repository or settings of its own.
fn gives_its_own_settings(args: &[String], environ: &Environment) -> bool {
    names_a_repository_or_settings(environ)
        || typed_command::read(args, environ).map_or(true, |command| command.names_its_repository() || !command.settings.is_empty())
}

/// Name the place a path in an address names, read from the folder the command acts on.
fn place_named(target: &Path, path: &str, environ: &Environment) -> PathBuf {
    let expanded = PathBuf::from(paths::expand_user(path, environ));
    if expanded.is_absolute() { expanded } else { target.join(expanded) }
}

/// Find the repository git enters at a place: the first of `<place>/.git`, `<place>`,
/// `<place>.git/.git` and `<place>.git` that is a file or a git directory. None when git enters none.
fn entered(place: &Path, environ: &Environment) -> Result<Option<RepositoryHere>, String> {
    let mut written = place.as_os_str().as_encoded_bytes();
    while let [rest @ .., last] = written && (*last == b'/' || *last == std::path::MAIN_SEPARATOR as u8) {
        written = rest;
    }
    for suffix in ENTERED_AS {
        let candidate = path_of_bytes(&[written, suffix.as_bytes()].concat()).ok_or_else(|| format!("{}: {NAME_NOT_READ}", place.display()))?;
        let below_a_folder = ENTERED_BELOW_A_FOLDER.contains(&suffix);
        match fs::metadata(&candidate) {
            Err(error) if finds_nothing(&error) => continue,
            Err(error) => return Err(format!("{}: {}", candidate.display(), paths::error_name(&error))),
            Ok(found) if found.is_file() => return through_a_file(&candidate, below_a_folder, environ),
            Ok(found) if found.is_dir() && is_git_directory(&candidate) => {
                let folder = if below_a_folder { candidate.parent().map_or_else(|| candidate.clone(), Path::to_path_buf) } else { candidate.clone() };
                return Ok(Some(repository_at(folder, &candidate, environ)));
            }
            Ok(_) if may_be_a_git_directory(&candidate) => return Err(format!("{}: git may take it for a git directory", candidate.display())),
            Ok(_) => {}
        }
    }
    Err(format!("{}: git enters no repository there", place.display()))
}

/// Find the repository a file git enters points at, none for a file that is no pointer.
fn through_a_file(file: &Path, below_a_folder: bool, environ: &Environment) -> Result<Option<RepositoryHere>, String> {
    if let Some(git_dir) = gitfile_target_as_git_reads(file) {
        let folder = match file.parent().filter(|_| below_a_folder) {
            Some(parent) => parent.to_path_buf(),
            None => git_dir.clone(),
        };
        return Ok(Some(repository_at(folder, &git_dir, environ)));
    }
    let mut start = Vec::new();
    let read = fs::File::open(file).and_then(|opened| opened.take(GITFILE_START.len() as u64).read_to_end(&mut start));
    read.map_err(|error| format!("{}: {}", file.display(), paths::error_name(&error)))?;
    if start.starts_with(GITFILE_START) {
        return Err(format!("{}: a pointer to a repository git may enter", file.display()));
    }
    Ok(None)
}

fn repository_at(folder: PathBuf, git_dir: &Path, environ: &Environment) -> RepositoryHere {
    RepositoryHere { folder, common_dir: paths::real_path(&surface::common_dir_of(git_dir, environ)) }
}
