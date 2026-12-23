//! Asks what to do with a command saw could not check or its guard refused, then runs it as typed
//! and scans the folder, or leaves the folder unchanged.

use std::env;
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal};
use std::path::Path;

use saw_git::folder_guard::RunWith;
use saw_platform::programs::attached::waited_in;
use saw_present::standin_messages::{left_unchanged_until_answered, left_unchanged_until_decided, run_as_typed_question, why_not_brought_in};

use super::editor_questions::{Asked, Question, RUN_AS_TYPED};
use super::local_destinations::run_as_typed_with;
use super::questions_folder::QuestionsFolder;
use super::saw::Saw;

const NOT_RUN: i32 = 127;
const GIT: &str = "git";

/// What the user decided about an update saw could not check.
enum Decision {
    RunAsTyped,
    LeaveUnchanged,
}

/// Tell whether a person can be asked: this run reads from a terminal and writes to one.
pub fn attended() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Tell whether this run's output goes to a terminal.
pub fn output_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// Ask whether to run a command saw could not check, then run it as typed and scan the folder, or
/// leave the folder unchanged. Gives the exit code.
pub fn run_or_leave(tool: &str, args: &[String], reason: &str, checked: bool, real: &Path, saw: &dyn Saw, folder: &Path) -> i32 {
    match decide(tool, args, reason, checked) {
        Decision::RunAsTyped => run_then_scan(tool, real, saw, args, folder),
        Decision::LeaveUnchanged => {
            eprintln!("{}", left_unchanged_until_decided(tool));
            2
        }
    }
}

/// Ask only the person at a terminal whether to run a command the folder guard refused, then run
/// it as typed and scan the folder, or leave the folder unchanged. Gives the exit code.
pub fn run_or_leave_in_person(tool: &str, args: &[String], reason: &str, real: &Path, saw: &dyn Saw, folder: &Path) -> i32 {
    let said = why_not_brought_in(reason, false);
    if attended() {
        eprint!("{}", run_as_typed_question(&said, &typed(tool, args), false));
        if matches!(read_answer().to_lowercase().as_str(), "y" | "yes") {
            return run_then_scan(tool, real, saw, args, folder);
        }
    } else {
        eprintln!("{said}");
    }
    eprintln!("{}", left_unchanged_until_answered(tool));
    2
}

/// Ask the user whether to run a command saw could not check, or checked and could not bring in:
/// a decision set ahead, else the person at a terminal, else the editor, else leave it unchanged.
fn decide(tool: &str, args: &[String], reason: &str, checked: bool) -> Decision {
    match env::var("SAW_GOVERN_DECISION").as_deref() {
        Ok("run-as-typed") => return Decision::RunAsTyped,
        Ok("leave-unchanged") => return Decision::LeaveUnchanged,
        _ => {}
    }
    let said = why_not_brought_in(reason, checked);
    if !attended() {
        eprintln!("{said}");
        let asked = Asked::CannotCheck { reason: reason.to_string(), checked };
        let answered = QuestionsFolder::named().and_then(|folder| folder.ask(&Question::about(tool, args, asked)));
        return if answered == Some(RUN_AS_TYPED) { Decision::RunAsTyped } else { Decision::LeaveUnchanged };
    }
    eprint!("{}", run_as_typed_question(&said, &typed(tool, args), checked));
    if matches!(read_answer().to_lowercase().as_str(), "y" | "yes") {
        Decision::RunAsTyped
    } else {
        Decision::LeaveUnchanged
    }
}

/// Run the command as typed with the real program, git reaching only the repositories on this machine
/// it may, then scan the folder it changed or created. Gives the real program's exit code.
fn run_then_scan(tool: &str, real: &Path, saw: &dyn Saw, args: &[String], folder: &Path) -> i32 {
    let run_with = if tool == GIT { run_as_typed_with(real, args, saw) } else { RunWith::default() };
    let given: Vec<OsString> = run_with.arguments.iter().chain(args).map(OsString::from).collect();
    let set: Vec<(String, OsString)> = run_with.environment.iter().map(|(name, value)| (name.clone(), OsString::from(value))).collect();
    let here = env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf());
    let code = waited_in(real, &given, &here, &[], &set).ok().flatten().unwrap_or(NOT_RUN);
    saw.scan(folder);
    code
}

fn typed(tool: &str, args: &[String]) -> String {
    format!("{tool} {}", args.join(" "))
}

/// Read one line the user typed, trimmed.
pub fn read_answer() -> String {
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    answer.trim().to_string()
}
