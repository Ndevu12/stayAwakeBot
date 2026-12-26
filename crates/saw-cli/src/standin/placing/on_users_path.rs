//! Puts the stand-in in front of git and gh through the PATH Windows keeps for the user, and tells
//! what new terminals and this one run.

use std::env;
use std::fs;
use std::path::Path;

use saw_domains::govern::path_entries::TerminalRuns;
use saw_domains::govern::users_path::{Beside, NotDone, put_first, take_out};
use saw_platform::programs::placed_copy::{remove_copy, same_contents, turn_off_in, turn_on_in, turned_on_in};
use saw_platform::registry_value::{RegistryValue, announce_environment_change};
use saw_present::standin_messages::placing::{could_not_remove, could_not_write, not_installed, now_checking};
use saw_present::standin_messages::users_path::{
    change_not_announced, folder_not_for_path, git_bash, new_terminals_check, new_terminals_not_known, open_programs_need_a_restart,
    path_changed_meanwhile, path_is_not_text, path_not_read, path_not_read_back, path_not_written, path_reads_back_differently, path_too_long,
    standin_not_in_place, standin_out_of_date, systems_path_comes_first, taken_off_path, this_terminal, this_terminal_not_known,
    tool_not_known, undo_any_time, users_path_comes_first,
};

use super::shell_files;
use super::stored_paths::{StoredPaths, Variables, this_terminal_runs};
use super::{NOT_PLACED, Placed, SHIM_NAMES, placed_at};
use crate::standin::found_programs::real_tool;

/// Tell whether a stand-in for a tool belongs in saw's folder: a new terminal finds the tool, or one
/// is in place and what a new terminal finds is not known.
pub fn has_a_use(shim: &Path, tool: &str) -> bool {
    let found = StoredPaths::read().ok().and_then(|paths| paths.find(tool, &shim.to_string_lossy()));
    found.unwrap_or_else(|| in_place(shim, tool))
}

fn in_place(shim: &Path, tool: &str) -> bool {
    placed_at(shim, tool).is_file()
}

/// Turn the check on for the placed copies and put their folder first on the user's PATH, then say
/// what new terminals run. Gives the exit code, zero when they check every tool they find.
pub fn turn_on(shim: &Path, saw: &str, tools: &[(&str, Placed)]) -> i32 {
    let which = |placed: Placed| tools.iter().filter(|(_, found)| *found == placed).map(|(tool, _)| *tool).collect::<Vec<_>>();
    let (placed, not_written) = (which(Placed::Done), which(Placed::NotWritten));
    if placed.is_empty() {
        if not_written.is_empty() {
            println!("{}", now_checking(&placed));
        }
        return NOT_PLACED;
    }
    if turn_on_in(shim).is_err() {
        eprintln!("{}", could_not_write(&shim.display().to_string()));
        return NOT_PLACED;
    }
    let folder = shim.to_string_lossy();
    match shim.to_str().ok_or(NotDone::FolderNotForPath).and_then(put_first_on_the_users_path) {
        Ok(changed) => announce(changed),
        Err(why) => {
            eprintln!("{}", why_not_done(&why, &folder));
            return NOT_PLACED;
        }
    }
    let covered = say_new_terminals(shim, &not_written);
    let git_bash_covered = has_git_bash().then(|| shell_files::turn_on_in_git_bash(shim, saw));
    say_git_bash(git_bash_covered);
    println!("{}\n{}", open_programs_need_a_restart(), undo_any_time());
    if covered && git_bash_covered != Some(false) { 0 } else { NOT_PLACED }
}

/// Tell whether Git Bash is on this machine, beside the git that commands run.
fn has_git_bash() -> bool {
    real_tool("git").is_some_and(|git| git.ancestors().skip(2).take(2).any(|folder| folder.join("bin").join("bash.exe").is_file()))
}

/// Say whether new Git Bash windows check updates, where there is one.
fn say_git_bash(covered: Option<bool>) {
    if let Some(on) = covered {
        println!("{}", git_bash(on));
    }
}

fn put_first_on_the_users_path(folder: &str) -> Result<bool, NotDone> {
    let variables = Variables::read();
    let beside = Beside { systems: &variables.systems_path()?, variable: &|name| variables.for_the_user(name) };
    put_first(&RegistryValue::users_path(), folder, &beside)
}

/// Take the folder off the user's PATH, then remove the copies. Gives the exit code.
pub fn turn_off(shim: &Path) -> i32 {
    let folder = shim.to_string_lossy();
    let variables = Variables::read();
    let off_path = match take_out(&RegistryValue::users_path(), &folder, &|name| variables.for_the_user(name)) {
        Ok(changed) => changed,
        Err(why) => {
            eprintln!("{}", why_not_done(&why, &folder));
            return NOT_PLACED;
        }
    };
    announce(off_path);
    let (cleaned, every_file) = shell_files::take_out();
    let was_on = turned_on_in(shim) || cleaned > 0;
    let removals = SHIM_NAMES.map(|tool| remove_copy(&placed_at(shim, tool)));
    let mut left: Vec<&Path> = removals.iter().flat_map(|removal| removal.left.iter().map(AsRef::as_ref)).collect();
    if turn_off_in(shim).is_err() {
        left.push(shim);
    }
    for file in &left {
        eprintln!("{}", could_not_remove(&file.display().to_string()));
    }
    let _ = fs::remove_dir(shim);
    let there_was_one = off_path || was_on || removals.iter().any(|removal| removal.there_was_one);
    println!("{}", if there_was_one { taken_off_path() } else { not_installed() });
    if left.is_empty() && every_file { 0 } else { NOT_PLACED }
}

/// Say what new terminals and this one run, and whether the placed copies are this saw's.
pub fn say_status(shim: &Path) {
    say_new_terminals(shim, &[]);
    println!("{}", say_this_terminal(shim));
    say_git_bash(has_git_bash().then(shell_files::is_on_in_git_bash));
    if env::current_exe().is_ok_and(|me| SHIM_NAMES.iter().any(|tool| in_place(shim, tool) && !same_contents(&me, &placed_at(shim, tool)))) {
        println!("{}", standin_out_of_date());
    }
}

fn say_this_terminal(shim: &Path) -> String {
    let runs = SHIM_NAMES.into_iter().filter(|tool| in_place(shim, tool)).map(|tool| this_terminal_runs(tool, &shim.to_string_lossy()));
    let mut on = turned_on_in(shim);
    let mut not_known = None;
    for run in runs {
        match run {
            TerminalRuns::TheStandin => {}
            TerminalRuns::NotKnown(entries) => not_known = Some(entries),
            _ => on = false,
        }
    }
    match not_known {
        Some(entries) if on => this_terminal_not_known(&entries),
        _ => this_terminal(on).into(),
    }
}

/// Say for each tool new terminals find whether they check it, and what to do where they do not.
/// Tells whether they check them all.
fn say_new_terminals(shim: &Path, not_written: &[&str]) -> bool {
    let saws = shim.to_string_lossy();
    let Ok(paths) = StoredPaths::read() else {
        println!("{}", new_terminals_not_known());
        return false;
    };
    let (mut checked, mut not_checked) = (Vec::new(), Vec::new());
    for tool in SHIM_NAMES.into_iter().filter(|tool| !not_written.contains(tool)) {
        let runs = paths.new_terminal_runs(tool, &saws);
        if runs == TerminalRuns::NoStandin || !turned_on_in(shim) {
            println!("{}", not_installed());
            return false;
        }
        if !in_place(shim, tool) {
            not_checked.extend((paths.find(tool, &saws) == Some(true)).then(|| standin_not_in_place(tool)));
            continue;
        }
        match runs {
            TerminalRuns::TheSystems(folders) => not_checked.push(systems_path_comes_first(tool, &folders)),
            TerminalRuns::TheUsers(folders) => not_checked.push(users_path_comes_first(tool, &folders)),
            TerminalRuns::NotKnown(entries) => not_checked.push(tool_not_known(tool, &entries)),
            TerminalRuns::TheStandin | TerminalRuns::NoStandin => checked.push(tool),
        }
    }
    if !checked.is_empty() {
        println!("{}", new_terminals_check(&checked));
    }
    for text in &not_checked {
        println!("{text}");
    }
    not_checked.is_empty() && not_written.is_empty()
}

fn announce(changed: bool) {
    if changed && !announce_environment_change() {
        eprintln!("{}", change_not_announced());
    }
}

fn why_not_done(why: &NotDone, folder: &str) -> String {
    match why {
        NotDone::NotText => path_is_not_text().into(),
        NotDone::FolderNotForPath => folder_not_for_path(folder),
        NotDone::TooLong => path_too_long().into(),
        NotDone::ChangedMeanwhile => path_changed_meanwhile().into(),
        NotDone::NotRead(error) => path_not_read(error),
        NotDone::NotWritten(error) => path_not_written(error),
        NotDone::NotReadBack(error) => path_not_read_back(error),
        NotDone::ReadsBackDifferently => path_reads_back_differently(),
    }
}
