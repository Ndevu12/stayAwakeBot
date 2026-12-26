//! Decides, as saw's git stand-in decides, whether a git or gh command runs as typed or goes to saw
//! first.

use std::path::{Path, PathBuf};

use super::command_line::command_of_an_option;
use super::destinations::reaches_this_machine;
use super::git_reads::Git;
use super::subcommand_options::{options_name_what_saw_checks, resolve};
use super::tables::{brings_no_files, table};
use super::typed_command::needs_no_repository;
use super::Environment;

/// What the stand-in does with a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// It runs as typed.
    RunsAsTyped,
    /// saw checks it.
    Checked,
    /// It brings no files, and saw checks what a setting, an option or the environment names.
    CheckedForWhatItNames,
}

/// Decide what the stand-in does with a `git` or `gh` command run in a folder with an environment,
/// asking git where a push or ls-remote goes.
pub fn decide(tool: &str, args: &[String], folder: &Path, environ: &Environment, git: &Git) -> Decision {
    match tool {
        "gh" if gh_brings_files(args) => Decision::Checked,
        "git" => git_decision(args, folder, environ, git),
        _ => Decision::RunsAsTyped,
    }
}

fn git_decision(args: &[String], folder: &Path, environ: &Environment, git: &Git) -> Decision {
    if needs_no_repository(args) {
        return Decision::RunsAsTyped;
    }
    let line = read_git_line(args);
    if !line.read {
        return Decision::Checked;
    }
    let Some(at) = line.subcommand else { return Decision::RunsAsTyped };
    let sub = command_of_an_option(&args[at]).unwrap_or(&args[at]);
    if !brings_no_files(sub) || line.names_a_work_tree || environ.contains_key("GIT_WORK_TREE") {
        return Decision::Checked;
    }
    let target = folder_acted_on(folder, &line);
    let place = Place { here: folder, target: &target, git };
    if names_what_saw_checks(sub, &args[at + 1..], &line.settings, environ, &place) {
        Decision::CheckedForWhatItNames
    } else {
        Decision::RunsAsTyped
    }
}

/// Give the folder a git command line acts on: the folder it runs in, joined with each `-C` path.
pub fn folder_acted_on(here: &Path, line: &GitLine<'_>) -> PathBuf {
    line.folders.iter().filter(|path| !path.is_empty()).fold(here.to_path_buf(), |target, path| target.join(path))
}

/// The folder a command runs in, the folder it acts on and the git that answers there.
pub struct Place<'a> {
    pub here: &'a Path,
    pub target: &'a Path,
    pub git: &'a Git,
}

/// A git command line read through git's global options.
pub struct GitLine<'a> {
    /// Where the subcommand is, or the option git runs one for, when git reaches one.
    pub subcommand: Option<usize>,
    /// Each `-C <path>` before the subcommand, in order.
    pub folders: Vec<&'a str>,
    /// Whether every option before the subcommand is one the stand-in reads with certainty.
    pub read: bool,
    /// The key of each `-c <key>=<value>` before the subcommand.
    pub settings: Vec<&'a str>,
    /// Whether `--work-tree` names the working tree.
    pub names_a_work_tree: bool,
}

/// Read git's global options up to the subcommand, stopping at the first option the stand-in
/// cannot read.
pub fn read_git_line(args: &[String]) -> GitLine<'_> {
    let mut line =
        GitLine { subcommand: None, folders: Vec::new(), read: true, settings: Vec::new(), names_a_work_tree: false };
    let mut i = 0;
    while let Some(arg) = args.get(i).map(String::as_str) {
        if !arg.starts_with('-') || command_of_an_option(arg).is_some() {
            line.subcommand = Some(i);
            return line;
        }
        if table("global_queries").contains(&arg) || arg.starts_with("--list-cmds=") {
            return line;
        }
        if arg == "--work-tree" || arg.starts_with("--work-tree=") {
            line.names_a_work_tree = true;
        }
        if table("global_flags").contains(&arg) || table("global_options_with_a_joined_value").iter().any(|p| arg.starts_with(p)) {
            i += 1;
            continue;
        }
        let Some(value) = args.get(i + 1).filter(|_| table("global_options_with_a_value").contains(&arg)) else {
            line.read = false;
            return line;
        };
        if arg == "-c" && names_commands(value) {
            line.read = false;
            return line;
        }
        if arg == "-C" {
            line.folders.push(value);
        }
        if arg == "-c" {
            line.settings.push(value.split('=').next().unwrap_or(""));
        }
        i += 2;
    }
    line
}

/// Whether a `-c <name>=<value>` sets a key in a section that changes which commands git runs.
fn names_commands(setting: &str) -> bool {
    let section = setting.split(['=', '.']).next().unwrap_or("").to_ascii_lowercase();
    table("sections_that_name_commands").contains(&section.as_str())
}

/// Tell whether a command that brings no files names a setting that may run something, an output
/// file, a program, an option git does not take, a hooks template, a configuration change or a fetch.
fn names_what_saw_checks(sub: &str, rest: &[String], settings: &[&str], environ: &Environment, place: &Place) -> bool {
    let runs_something = |key: &&str| {
        let key = key.to_ascii_lowercase();
        let section = key.split('.').next().unwrap_or("");
        !(table("settings_that_run_nothing").contains(&key.as_str()) || table("sections_that_run_nothing").contains(&section))
    };
    if settings.iter().any(runs_something) || table("settings_variables").iter().any(|name| environ.contains_key(*name)) {
        return true;
    }
    let every: Vec<&str> = rest.iter().map(String::as_str).collect();
    let resolved = resolve(sub, &every);
    match sub {
        _ if options_name_what_saw_checks(sub, &every, resolved.as_ref()) => true,
        "init" | "maintenance" => true,
        "push" | "ls-remote" => resolved.as_ref().is_none_or(|resolved| reaches_this_machine(sub, resolved, place)),
        "config" => {
            let words: Vec<&str> = every.iter().copied().take_while(|arg| *arg != "--").filter(|arg| !arg.starts_with('-')).collect();
            !config_only_reads(&every, &words)
        }
        "remote" => resolved.as_ref().is_none_or(|resolved| resolved.words.first().is_some_and(|word| word == "update")),
        _ => false,
    }
}

/// Whether a `git config` command only reads.
fn config_only_reads(options: &[&str], words: &[&str]) -> bool {
    let named: Vec<Option<&str>> =
        options.iter().filter(|arg| arg.starts_with("--")).map(|arg| config_option(arg)).collect();
    if named.iter().any(|option| option.map_or(true, |name| table("config_writes").contains(&name)))
        || options.iter().any(|arg| *arg == "-e")
    {
        return false;
    }
    named.iter().flatten().any(|name| table("config_reads").contains(name))
        || options.iter().any(|arg| *arg == "-l")
        || matches!(words.first(), Some(&"get") | Some(&"list"))
        || (words.len() == 1 && !matches!(words[0], "set" | "unset" | "edit" | "rename-section" | "remove-section"))
}

/// Name in full the `git config` long option an argument names: itself, the one its `--no-` form
/// turns off, or the one it abbreviates. None for no listed option, or several.
fn config_option(arg: &str) -> Option<&'static str> {
    let written = arg.split('=').next().unwrap_or("");
    let name = written.strip_prefix("--no-").unwrap_or(&written[2..]);
    let listed = || table("config_reads").iter().chain(table("config_writes")).chain(table("config_other_options")).copied();
    if let Some(exact) = listed().find(|option| &option[2..] == name) {
        return Some(exact);
    }
    let mut abbreviated = listed().filter(|option| !name.is_empty() && option[2..].starts_with(name));
    match (abbreviated.next(), abbreviated.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// Tell whether a gh command brings files into the folder it runs in.
pub fn gh_brings_files(args: &[String]) -> bool {
    let mut words = Vec::new();
    let mut given = args.iter().map(String::as_str).take_while(|a| *a != "--");
    while let Some(arg) = given.next() {
        if table("gh_repository_options").contains(&arg) {
            given.next();
        } else if !arg.starts_with('-') {
            words.push(arg);
        }
    }
    words.len() >= 2 && table("gh_commands_that_bring_files").contains(&words[..2].join(" ").as_str())
}
