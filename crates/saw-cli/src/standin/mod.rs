//! saw's git stand-in: runs a git or gh command that brings no files as typed or without the
//! folder's program-starting settings, and asks `saw govern` about the rest.

mod bytes_only;
mod decisions;
mod editor_questions;
pub mod found_programs;
mod govern;
mod let_in;
mod local_destinations;
mod naming;
mod placing;
mod questions_folder;
mod run_with;
mod running;
pub mod saw;

use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::runs_directly::{decide, folder_acted_on, read_git_line, Decision};
use saw_git::command_typing::text_environment::environment_as_text;
use saw_git::command_typing::typed_command::take_environment;
use saw_platform::env::environment_key;
use saw_platform::programs::placed_copy::this_copy_is_turned_on;
use saw_present::standin_messages::real_program_not_found;

use saw::{InThisProcess, Saw};

const ADMIN_SUBCOMMANDS: [&str; 3] = ["install", "status", "uninstall"];
const TOOLS: [&str; 2] = ["git", "gh"];

/// Run the stand-in with this process's arguments and environment, asking saw's engine in this
/// process. Gives the exit code.
pub fn run() -> i32 {
    run_with(&InThisProcess)
}

/// Run the stand-in with this process's arguments and environment, asking the saw given. Gives the
/// exit code.
pub fn run_with(saw: &dyn Saw) -> i32 {
    let raw: Vec<std::ffi::OsString> = env::args_os().collect();
    let Some(argv) = bytes_only::as_text(&raw) else { return bytes_only::run(&raw) };
    let argv0 = argv.first().map(String::as_str).unwrap_or("");
    let base = naming::invoked_name(argv0);
    let by_its_own_name = !TOOLS.iter().any(|tool| naming::same_file_name(&base, tool)) && env::var_os(naming::TOOL_VARIABLE).is_none();
    let rest = argv.get(1..).unwrap_or(&[]);
    let (tool, args, must_check) = match rest.first().map(String::as_str) {
        Some(sub) if by_its_own_name && ADMIN_SUBCOMMANDS.contains(&sub) => return placing::manage(sub, &rest[1..]),
        Some(sub) if by_its_own_name && TOOLS.contains(&sub) => (sub.to_string(), rest[1..].to_vec(), true),
        _ => match naming::tool_name(argv0) {
            Some(tool) => (tool, rest.to_vec(), false),
            None => return running::passthrough_raw(&argv),
        },
    };
    let Some(real) = found_programs::real_tool(&tool) else {
        eprintln!("{}", real_program_not_found(&tool));
        return 127;
    };
    if governing() || must_check {
        if let Some(code) = governed(saw, &tool, &args, &real, must_check) {
            return code;
        }
    }
    running::run_real(&real, &args)
}

/// Decide a command while saw governs: run it as typed or without the folder's settings, ask saw,
/// or refuse it. Gives the exit code, none to run the real program as typed.
fn governed(saw: &dyn Saw, tool: &str, args: &[String], real: &Path, must_check: bool) -> Option<i32> {
    let environ = match environment() {
        Ok(environ) => environ,
        Err(why) => return Some(decisions::run_or_leave_in_person(tool, args, &why, real, saw, &target_repo(args))),
    };
    let decided = sent_to_saw(tool, args, real, &environ);
    let mut guarded = None;
    if decided == Decision::RunsAsTyped && tool == "git" {
        let answer = run_with::run_with_for(real, args, saw);
        if let Ok(run_with) = &answer {
            return Some(running::run_real_with(real, args, run_with));
        }
        guarded = Some(answer);
    }
    if decided != Decision::RunsAsTyped || guarded.is_some() {
        let refused = matches!(guarded, Some(Err(_)));
        if let Some(code) = govern::govern(saw, tool, args, real, decided != Decision::Checked, must_check || refused) {
            return Some(code);
        }
    }
    if tool != "git" {
        return None;
    }
    Some(match guarded.unwrap_or_else(|| run_with::run_with_for(real, args, saw)) {
        Ok(run_with) => running::run_real_with(real, args, &run_with),
        Err(why) => decisions::run_or_leave_in_person(tool, args, &why, real, saw, &target_repo(args)),
    })
}

/// Decide whether a command goes to saw first, asking the real git where a push goes.
fn sent_to_saw(tool: &str, args: &[String], real: &Path, environ: &HashMap<String, String>) -> Decision {
    let (left, _taken) = take_environment(environ);
    let folder = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    decide(tool, args, &folder, environ, &Reads::new(&left).running(real))
}

/// Tell whether a placer or `saw govern install` turned the stand-in on.
fn governing() -> bool {
    env::var_os("SAW_GOVERN_HOLDING").is_some() || on_in_terminals()
}

/// Tell whether `saw govern install` turned the stand-in on: in this shell, or beside this copy.
fn on_in_terminals() -> bool {
    env::var_os("SAW_GOVERN_SYSTEM").is_some() || this_copy_is_turned_on()
}

/// Read this process's environment, each name spelled the way this system compares names, or say
/// why a variable git finds its settings by cannot be read.
fn environment() -> Result<HashMap<String, String>, String> {
    environment_as_text(env::vars_os().map(|(name, value)| (environment_key(&name), value)))
}

/// Name the folder the command acts on: the current folder, moved by each `git -C <path>` before
/// the subcommand.
fn target_repo(args: &[String]) -> PathBuf {
    folder_acted_on(&env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), &read_git_line(args))
}
