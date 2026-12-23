//! Tells which remotes a git command reaches: those it names, by the shipped tables, or remotes it
//! does not name, such as every remote or each submodule's. Asks git only about submodules.

use std::path::Path;

use super::super::git::Git;
use super::super::{repository_of, Environment};
use crate::command_typing::destinations::repositories_named;
use crate::command_typing::git_reads::{AnswersReads, Call};
use crate::command_typing::subcommand_options::{resolve, Resolved};
use crate::command_typing::tables::table;

const REMOTE: &str = "remote";
const ADD: &str = "add";
const PUSH: &str = "push";
const NO_SUBMODULES: &str = "--no-recurse-submodules";
const GITLINK_MODE: &[u8] = b"160000 ";
const MODULES_FOLDER: &str = "modules";
const A_PLAIN_COMMAND: &str = "status";
const PUSH_RECURSION: &str = r"^(push\.recursesubmodules|submodule\.recurse)$";
const PUSHES_NO_SUBMODULE: [&str; 5] = ["check", "no", "false", "off", "0"];
const NO_MATCH: i32 = 1;
const REACHES_UNNAMED: &str = "the command may reach a repository on this machine it does not name";
const PUSHES_SUBMODULES: &str = "the push may push submodules to repositories it does not name";
const FETCHES_SUBMODULES: &str = "the command may fetch submodules from repositories it does not name";
const ADDS_AND_MAY_FETCH: &str = "the remote it adds may be fetched from";
const UNLISTED_OPTION: &str = "the command has an option git does not list";
const NOT_NAMED: &str = "git does not name the repository the command reaches";

/// The remotes a command reaches.
pub(super) enum Reaches {
    /// It reaches no remote.
    Nothing,
    /// It reaches the remotes or addresses it names, by these names.
    Named(Vec<String>),
    /// It may reach a remote it does not name, and why.
    Unnamed(&'static str),
}

/// Tell which remotes a git subcommand with its words reaches, run in the folder it acts on.
pub(super) fn remotes_reached(git: &Git, sub: &str, rest: &[String], target: &Path, environ: &Environment) -> Reaches {
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let resolved = resolve(sub, &rest);
    if reaches_unnamed(sub, &rest, resolved.as_ref()) {
        return Reaches::Unnamed(REACHES_UNNAMED);
    }
    if sub == REMOTE {
        return remotes_an_action_reaches(&rest);
    }
    if !table("commands_that_reach_the_repository_they_name_first").contains(&sub) {
        return Reaches::Nothing;
    }
    let Some(resolved) = resolved else { return Reaches::Unnamed(UNLISTED_OPTION) };
    if sub == PUSH && may_push_submodules(git, target) {
        return Reaches::Unnamed(PUSHES_SUBMODULES);
    }
    if may_fetch_submodules(git, sub, &rest, target, environ) {
        return Reaches::Unnamed(FETCHES_SUBMODULES);
    }
    repositories_named(sub, &resolved, target, git).map_or(Reaches::Unnamed(NOT_NAMED), Reaches::Named)
}

/// Tell whether a command may reach a remote it does not name: a subcommand, or a word or option
/// after it, the shipped table lists.
fn reaches_unnamed(sub: &str, rest: &[&str], resolved: Option<&Resolved>) -> bool {
    let options = resolved.map(|resolved| resolved.options.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>()).unwrap_or_default();
    table("commands_that_may_reach_repositories_they_do_not_name").iter().any(|listed| match listed.split_once(' ') {
        None => *listed == sub,
        Some((listed_sub, token)) => {
            let given = |arg: &&str| *arg == token || arg.strip_prefix(token).is_some_and(|after| after.starts_with('='));
            listed_sub == sub && (rest.iter().any(|arg| given(arg)) || options.iter().any(|name| given(name)))
        }
    })
}

/// Name the remotes a `git remote` action reaches: every name after one the shipped table lists, none
/// for another action, and an `add` given any option may fetch the remote it adds.
fn remotes_an_action_reaches(rest: &[&str]) -> Reaches {
    let Some(at) = rest.iter().position(|word| !word.starts_with('-')) else { return Reaches::Nothing };
    let after = &rest[at + 1..];
    if rest[at] == ADD {
        return if after.iter().any(|word| word.starts_with('-')) { Reaches::Unnamed(ADDS_AND_MAY_FETCH) } else { Reaches::Nothing };
    }
    if !table("remote_actions_that_reach_the_remotes_they_name").contains(&rest[at]) {
        return Reaches::Nothing;
    }
    Reaches::Named(after.iter().filter(|word| !word.starts_with('-')).map(|word| word.to_string()).collect())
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

/// Tell whether a fetch or pull not told to leave submodules may fetch them: its repository holds a
/// submodule in its index or a submodule's git folder, or git did not answer.
fn may_fetch_submodules(git: &Git, sub: &str, rest: &[&str], target: &Path, environ: &Environment) -> bool {
    if !table("subcommands_that_fetch_submodules_unless_told_not_to").contains(&sub) || rest.contains(&NO_SUBMODULES) {
        return false;
    }
    let listed = git.answer_read(&Call::repository(target, &["ls-files", "--stage", "-z"]));
    let Some(listed) = listed.succeeded() else { return true };
    let holds_a_submodule = listed.split(|byte| *byte == 0).any(|entry| entry.starts_with(GITLINK_MODE));
    holds_a_submodule || repository_of(git, target, &[A_PLAIN_COMMAND.to_string()], environ).is_none_or(|common| common.join(MODULES_FOLDER).exists())
}
