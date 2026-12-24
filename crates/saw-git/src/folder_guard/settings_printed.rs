//! Runs the git commands that print settings as typed, but for a pager a repository chose.

use std::path::Path;

use super::exec_keys::rule_for;
use super::fingerprint::runs_a_program;
use super::{locate, operator_entries, paths, surface, Environment, RunWith};
use crate::command_typing::git_reads::Git;
use crate::command_typing::typed_command::{self, TypedCommand};

const SUBCOMMANDS: [&str; 2] = ["config", "var"];
const BLOB_OPTION: &str = "--blob";
const SHORTEST_BLOB_SPELLING: usize = 3;
const END_OF_OPTIONS: [&str; 2] = ["--", "--end-of-options"];

const PAGER_KEY: &str = "core.pager";
/// The variable whose pager git starts before any its settings name.
const PAGER_FIRST: &str = "GIT_PAGER";
/// The variable whose pager git starts when no setting names one.
const PAGER_LAST: &str = "PAGER";
/// The name git takes for no pager.
const NO_PAGER: &str = "cat";

/// Tell whether a command only prints or writes settings: it edits none, names no blob to read them from and opens no manual.
pub(super) fn prints_settings(subcommand: &str, rest: &[String]) -> bool {
    let config = subcommand == "config";
    let edits = rest.iter().any(|arg| arg == "-e" || arg == "--edit");
    let first_word = rest.iter().find(|arg| !arg.starts_with('-'));
    let opens_the_manual = rest.first().is_some_and(|arg| arg == "--help");
    SUBCOMMANDS.contains(&subcommand) && !(opens_the_manual || edits || (config && first_word.is_some_and(|word| word == "edit")) || (config && names_a_blob(rest)))
}

/// Tell whether the arguments after `config` name a blob to read settings from: `--blob`, or a
/// leading part of it over three characters, before `--` or `--end-of-options`.
fn names_a_blob(rest: &[String]) -> bool {
    rest.iter().take_while(|arg| !END_OF_OPTIONS.contains(&arg.as_str())).any(|arg| {
        let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        name.len() > SHORTEST_BLOB_SPELLING && BLOB_OPTION.starts_with(name)
    })
}

/// Give how to run such a command: as typed, and through the person's own pager or none when the settings of the
/// repository it acts on name a pager or cannot be read.
pub(super) fn with_no_pager_of_a_repository(git: &Git, place: &Path, subcommand: &str, args: &[String], environ: &Environment) -> RunWith {
    if environ.contains_key(PAGER_FIRST) {
        return RunWith::default();
    }
    let named_for_it = format!("pager.{subcommand}");
    let read = typed_command::read(args, environ).ok().and_then(|command| Pagers::read(git, place, &named_for_it, command, environ));
    let pager = match read {
        Some(pagers) if !pagers.named_by_a_repository => return RunWith::default(),
        Some(pagers) => pagers.own,
        None => None,
    };
    let pager = pager.or_else(|| environ.get(PAGER_LAST).cloned()).unwrap_or_else(|| NO_PAGER.to_string());
    RunWith { environment: vec![(PAGER_FIRST.to_string(), pager)], ..RunWith::default() }
}

/// The pagers the settings of a command name.
struct Pagers {
    named_by_a_repository: bool,
    /// The one the person's own settings and the command line name, `cat` for none wanted.
    own: Option<String>,
}

impl Pagers {
    /// Read them, None when some of the settings cannot be read.
    fn read(git: &Git, place: &Path, named_for_it: &str, command: TypedCommand, environ: &Environment) -> Option<Pagers> {
        git.use_no_hooks_folder(&paths::no_hooks_folder(environ).ok()?);
        let found = locate::found(git, place, &command, environ).ok()?;
        let top = found.as_ref().and_then(|found| found.top.as_deref());
        let (mut own, controlled) = operator_entries(git, found.as_ref().map_or(place, |found| found.git_dir.as_path()), top)?;
        let held = found.as_ref().map(|found| surface::read(git, &found.git_dir, top, environ));
        let names_a_pager = |key: &str| [PAGER_KEY, named_for_it].contains(&key.to_lowercase().as_str());
        let named = held.iter().flat_map(|held| &held.commands).chain(&controlled).any(|named| names_a_pager(&named.key));
        own.extend(command.settings);
        Some(Pagers { named_by_a_repository: named || held.is_some_and(|held| !held.unexamined.is_empty()), own: own_pager(&own, named_for_it, environ) })
    }
}

/// Find the pager git takes from some settings, in git's order: the last named for the command, else the last for all.
fn own_pager(settings: &[(String, Option<String>)], named_for_it: &str, environ: &Environment) -> Option<String> {
    let last = |wanted: &str| settings.iter().rev().find(|(key, _)| key.eq_ignore_ascii_case(wanted)).and_then(|(_, value)| value.clone());
    let for_it = last(named_for_it).filter(|value| rule_for(named_for_it).is_some_and(|rule| runs_a_program(rule, named_for_it, value, environ)));
    for_it.or_else(|| last(PAGER_KEY))
}
