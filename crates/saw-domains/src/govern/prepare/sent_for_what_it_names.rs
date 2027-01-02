//! Answers a command the stand-in reads as bringing no files and sends for an option, a setting or
//! the environment it names.

use std::path::Path;

use saw_git::Git;
use saw_git::command_typing::config_and_init::{setting_a_config_command_writes, template_an_init_copies_from};
use saw_git::command_typing::named_by_options::{NamedByOptions, named_by_its_options};
use saw_git::command_typing::subcommand_options::resolve;
use saw_git::command_typing::tables::table;
use saw_git::governed::ReplayedCommand;
use saw_git::governed::asked::{maintenance_prefetches, template_folder_setting};
use saw_git::governed::runs_from_the_folder::{lies_in_a_working_tree, settings_running_working_tree_files};

use super::before_replay::{BRINGS_NOTHING, Before, FETCHES, lets_a_push_write, runs_sentence};
use super::push_and_ls_remote::{NAMES_AN_UNLISTED_OPTION, ls_remote, push};

pub const RUNS_A_PROGRAM: &str = "a command that runs a program it names cannot be checked";
pub const WRITES_A_FILE: &str = "the command writes a file saw does not check; have git write it to standard output instead";
pub const WRITES_A_NAMED_FILE: &str = "the command writes a file saw does not check";
pub const WRITES_AN_ARCHIVE: &str = "the command writes a file saw does not check; have git write it to standard output instead, naming its format with --format";
pub const LETS_A_PUSH_WRITE: &str = "the command lets a push change this folder's files; check it first";
const SCHEDULES_FETCHES: [&str; 2] = ["start", "register"];
const TASK_OPTION: &str = "--task";
const PREFETCH_TASK: &str = "prefetch";

/// Answer a command the stand-in reads as bringing no files and sends for what it names, run in
/// `folder` with `top` the top of its working tree.
pub fn sent_for_what_it_names(git: &Git, folder: &Path, top: Option<&Path>, command: &ReplayedCommand) -> Before {
    let rest: Vec<&str> = command.rest.iter().map(String::as_str).collect();
    if let Some(named) = named_by_its_options(&command.sub, &rest) {
        return Before::Unchecked(for_what_its_options_name(named, &command.sub).into(), None);
    }
    if command.sub == "remote" && resolve("remote", &rest).is_none_or(|resolved| resolved.words.first().is_some_and(|word| word == "update")) {
        return Before::Unchecked(FETCHES.into(), None);
    }
    let asked = match command.sub.as_str() {
        "push" => return push(git, folder, &rest),
        "ls-remote" => return ls_remote(git, folder, &rest),
        "maintenance" => return maintenance(git, folder, &rest),
        "init" => copies_hooks_from_a_working_tree(git, folder, command),
        "config" => changes_what_git_runs(git, folder, top, &command.rest),
        _ => None,
    };
    asked.map_or_else(|| Before::Passthrough(BRINGS_NOTHING.into()), Before::Asks)
}

/// Say why a subcommand whose options name what saw checks cannot be checked.
pub(super) fn for_what_its_options_name(named: NamedByOptions, sub: &str) -> &'static str {
    match named {
        NamedByOptions::RunsAProgram => RUNS_A_PROGRAM,
        NamedByOptions::WritesAFile => writes_a_file(sub),
        NamedByOptions::Fetches => FETCHES,
        NamedByOptions::NotRead => NAMES_AN_UNLISTED_OPTION,
    }
}

/// Say why a subcommand that writes a file it names cannot be checked, with how to have git write it
/// where saw sees it when there is a way.
pub fn writes_a_file(sub: &str) -> &'static str {
    if table("subcommands_that_write_a_file_only_to_a_name").contains(&sub) {
        WRITES_A_NAMED_FILE
    } else if table("subcommands_whose_standard_output_needs_its_format_named").contains(&sub) {
        WRITES_AN_ARCHIVE
    } else {
        WRITES_A_FILE
    }
}

/// Answer a maintenance command: one that schedules runs, or a run that fetches, is not checked.
fn maintenance(git: &Git, folder: &Path, rest: &[&str]) -> Before {
    let first_word = rest.iter().find(|arg| !arg.starts_with('-')).copied();
    if first_word.is_some_and(|word| SCHEDULES_FETCHES.contains(&word)) {
        return Before::Unchecked(FETCHES.into(), None);
    }
    if first_word != Some("run") {
        return Before::Passthrough(BRINGS_NOTHING.into());
    }
    let mut tasks: Vec<&str> = rest.iter().filter_map(|arg| arg.strip_prefix("--task=")).collect();
    tasks.extend(rest.windows(2).filter(|pair| pair[0] == TASK_OPTION).map(|pair| pair[1]));
    let scheduled = rest.iter().any(|arg| *arg == "--schedule" || arg.starts_with("--schedule=") || *arg == "--auto");
    if tasks.contains(&PREFETCH_TASK) || scheduled || (tasks.is_empty() && maintenance_prefetches(git, folder)) {
        return Before::Unchecked(FETCHES.into(), None);
    }
    Before::Passthrough(BRINGS_NOTHING.into())
}

/// Ask first about a `git init` that copies hooks from a template folder in a working tree.
fn copies_hooks_from_a_working_tree(git: &Git, folder: &Path, command: &ReplayedCommand) -> Option<String> {
    let named = template_an_init_copies_from(&command.rest, &command.typed.template, &command.typed.settings);
    let template = if named.is_empty() { template_folder_setting(git, folder) } else { named };
    (!template.is_empty() && lies_in_a_working_tree(git, &template, folder))
        .then(|| format!("the command copies hooks from {template}, a folder in a git working tree; check it first"))
}

/// Ask first about a `git config` that edits by hand, sets what makes git run files from a working
/// tree, or lets a push change this folder's files.
fn changes_what_git_runs(git: &Git, folder: &Path, top: Option<&Path>, rest: &[String]) -> Option<String> {
    let settings = match setting_a_config_command_writes(rest) {
        Ok(settings) => settings,
        Err(sentence) => return Some(sentence.into()),
    };
    let runs = settings_running_working_tree_files(git, folder, top, &settings, None);
    if !runs.is_empty() {
        return Some(runs_sentence(&runs));
    }
    lets_a_push_write(&settings).then(|| LETS_A_PUSH_WRITE.into())
}
