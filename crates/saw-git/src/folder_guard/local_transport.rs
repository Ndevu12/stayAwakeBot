//! Finds the repositories on this machine a git command reaches through git's local transport, by
//! the addresses git itself names for them, and the repository git enters at each. Nothing is run.

mod entered;
mod remotes_reached;

use std::path::{Path, PathBuf};

use saw_platform::files::path_of_bytes;

use super::git::Git;
use super::starts_no_program::names_a_repository_or_settings;
use super::{paths, Environment};
use crate::command_typing::command_line::{self, configured_alias};
use crate::command_typing::destinations::{addresses_of, is_network_address};
use crate::command_typing::git_reads::{AnswersReads, Call};
use crate::command_typing::typed_command;
use entered::entered;
pub use entered::RepositoryHere;
use remotes_reached::{remotes_reached, Reaches};

const CLONE: &str = "clone";
const PUSH: &str = "push";
const FILE_SCHEME: &str = "file:";
const NOT_PLAIN: [&str; 3] = ["://", "::", "%"];
const GIVES_ITS_OWN_SETTINGS: &str = "the command gives its own repository or settings for where it goes";
const NOT_NAMED: &str = "git does not name the repository the command reaches";
const WORKING_TREE_TOP: [&str; 3] = ["rev-parse", "--is-bare-repository", "--show-toplevel"];
const NOT_BARE: &[u8] = b"false\n";

/// How a command reaches the repositories on this machine it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// It fetches from them or reads their references.
    FetchesFrom,
    /// It pushes into them, and git runs their programs that receive a push.
    PushesInto,
}

/// The repositories on this machine a command reaches through git's local transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachedHere {
    /// It reaches these in this way, none when it reaches no repository here.
    Repositories(Vec<RepositoryHere>, Reach),
    /// git names this address for a repository the command reaches, and it names no folder here saw can place.
    NotNamedByItsFolder(String),
    /// saw cannot tell which it reaches, and why.
    Unknown(String),
}

/// Find the repositories on this machine a git command run in a folder reaches through git's local
/// transport, by the addresses git names for every remote it reaches.
pub fn reached_here(git: &Git, folder: &Path, args: &[String], environ: &Environment) -> ReachedHere {
    let reading = command_line::read(args, folder, &|at, name| configured_alias(git, at, name));
    if !reading.readable {
        return ReachedHere::Unknown(reading.reason);
    }
    let Some(sub) = reading.subcommand.as_deref() else { return ReachedHere::Repositories(Vec::new(), Reach::FetchesFrom) };
    let reach = if sub == PUSH { Reach::PushesInto } else { Reach::FetchesFrom };
    let target = reading.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    let named = match remotes_reached(git, sub, &reading.rest, &target, environ) {
        Reaches::Nothing => return ReachedHere::Repositories(Vec::new(), reach),
        Reaches::Unnamed(why) => return ReachedHere::Unknown(why.to_string()),
        Reaches::Named(named) => named,
    };
    if gives_its_own_settings(args, environ) {
        return ReachedHere::Unknown(GIVES_ITS_OWN_SETTINGS.to_string());
    }
    let place = (sub != CLONE).then_some(target.as_path());
    if place.is_none() {
        match paths::no_hooks_folder(environ) {
            Ok(no_hooks) => git.use_no_hooks_folder(&no_hooks),
            Err(why) => return ReachedHere::Unknown(why),
        }
    }
    let Some(addresses) = addresses_of(&named, sub == PUSH, place, git) else { return ReachedHere::Unknown(NOT_NAMED.to_string()) };
    let mut reached = Vec::new();
    let mut relative_from = None;
    for address in addresses.iter().filter(|address| !is_network_address(address)) {
        let Some(path) = plain_path(address) else { return ReachedHere::NotNamedByItsFolder(address.clone()) };
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            let from = relative_from.get_or_insert_with(|| resolved_from(git, sub, &target));
            let Some(from) = from else { return ReachedHere::NotNamedByItsFolder(address.clone()) };
            from.join(path)
        };
        match entered(&path, environ) {
            Ok(Some(one)) if !reached.contains(&one) => reached.push(one),
            Ok(_) => {}
            Err(why) => return ReachedHere::Unknown(why),
        }
    }
    ReachedHere::Repositories(reached, reach)
}

/// Give the path an address names with no scheme, remote helper or `%`, none for any other address.
fn plain_path(address: &str) -> Option<&Path> {
    let plain = !address.starts_with(FILE_SCHEME) && !NOT_PLAIN.iter().any(|mark| address.contains(mark));
    plain.then(|| Path::new(address))
}

/// Give the folder git resolves a relative address from: the folder a clone runs in, else the top of
/// the working tree the command acts on. None when git names no working tree there.
fn resolved_from(git: &Git, sub: &str, target: &Path) -> Option<PathBuf> {
    if sub == CLONE {
        return Some(target.to_path_buf());
    }
    let answer = git.answer_read(&Call::repository(target, &WORKING_TREE_TOP));
    let top = answer.succeeded()?.strip_prefix(NOT_BARE)?.strip_suffix(b"\n")?;
    if top.contains(&b'\n') {
        return None;
    }
    path_of_bytes(top).filter(|top| top.is_absolute())
}

/// Tell whether the command line or its environment gives a repository or settings of its own.
fn gives_its_own_settings(args: &[String], environ: &Environment) -> bool {
    names_a_repository_or_settings(environ)
        || typed_command::read(args, environ).map_or(true, |command| command.names_its_repository() || !command.settings.is_empty())
}
