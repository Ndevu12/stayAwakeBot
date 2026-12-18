//! Answers a push or an ls-remote the stand-in sends for what it names, by the repositories it
//! reaches.

use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::command_typing::destinations::{destinations, is_network_address};
use saw_git::command_typing::subcommand_options::resolve;
use saw_git::governed::asked::is_a_bare_repository;
use saw_git::governed::runs_from_the_folder::places::expanded;

use super::before_replay::{BRINGS_NOTHING, Before, PUSHES_INTO_A_FOLDER};

pub const NAMES_AN_UNLISTED_OPTION: &str = "a command with an option git does not list, or a shortened one that could mean several, cannot be checked";
pub const READS_A_REPOSITORY_HERE: &str = "a command that reads a repository on this machine cannot be checked";
pub const REACHES_NEITHER_THE_NETWORK_NOR_A_FOLDER: &str = "a push or ls-remote to an address that is neither on the network nor a folder here cannot be checked";
pub const REACHES_A_REPOSITORY_GIT_DOES_NOT_NAME: &str = "a push or ls-remote whose repository git does not name cannot be checked";

fn unchecked(reason: &str) -> Before {
    Before::Unchecked(reason.into(), None)
}

/// Answer a push run in `folder`: one that reaches a repository with a working tree on this machine
/// is not checked.
pub fn push(git: &Git, folder: &Path, rest: &[&str]) -> Before {
    let Some(resolved) = resolve("push", rest) else { return unchecked(NAMES_AN_UNLISTED_OPTION) };
    let Some(addresses) = destinations("push", &resolved, folder, git) else { return unchecked(REACHES_A_REPOSITORY_GIT_DOES_NOT_NAME) };
    for address in addresses.iter().filter(|address| !is_network_address(address)) {
        let Some(place) = local_place(git, folder, address) else { return unchecked(REACHES_NEITHER_THE_NETWORK_NOR_A_FOLDER) };
        if !is_a_bare_repository(git, &place) {
            return unchecked(PUSHES_INTO_A_FOLDER);
        }
    }
    Before::Passthrough(BRINGS_NOTHING.into())
}

/// Answer an ls-remote run in `folder`: one that reads a repository on this machine is not checked.
pub fn ls_remote(git: &Git, folder: &Path, rest: &[&str]) -> Before {
    let Some(resolved) = resolve("ls-remote", rest) else { return unchecked(NAMES_AN_UNLISTED_OPTION) };
    let Some(addresses) = destinations("ls-remote", &resolved, folder, git) else { return unchecked(REACHES_A_REPOSITORY_GIT_DOES_NOT_NAME) };
    match addresses.iter().find(|address| !is_network_address(address)) {
        Some(address) if local_place(git, folder, address).is_none() => unchecked(REACHES_NEITHER_THE_NETWORK_NOR_A_FOLDER),
        Some(_) => unchecked(READS_A_REPOSITORY_HERE),
        None => Before::Passthrough(BRINGS_NOTHING.into()),
    }
}

/// Find the folder on this machine an address reaches, None for an address elsewhere.
fn local_place(git: &Git, folder: &Path, address: &str) -> Option<PathBuf> {
    let address = if let Some(path) = address.strip_prefix("file://") {
        path
    } else if let Some(path) = address.strip_prefix("file:") {
        path
    } else if address.contains("::") || address.contains("://") || is_network_address(address) {
        return None;
    } else {
        address
    };
    let named = expanded(git, address);
    let path = if named.is_absolute() { named } else { folder.join(named) };
    path.exists().then_some(path)
}
