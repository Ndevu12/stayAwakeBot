//! Runs a saw command line inside this process the way the `saw` program runs it: read by saw's parser,
//! after the watcher's reminder.

use std::ffi::OsString;
use std::io;

use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::os_text::os_text;
use saw_platform::own_search_path::LeftOut;
use saw_platform::programs::ExitCode;
use saw_platform::terminal::{self, StandardStream};
use saw_present::command_line::help;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::arguments::{self, Outcome, Parsed, Refused};
use crate::commands::govern::{self, Answered};
use crate::commands::watch::reminder::watcher_reminder;
use crate::commands::{self, scan};

/// The exit code of a command line saw refuses.
pub const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;

/// Give what every program of saw answers to `--version`.
pub fn version_line() -> String {
    format!("saw (stayawakebot) {RELEASE}")
}

/// Answer a `saw govern prepare` or `apply` line without printing its document.
pub fn govern_answer(words: &[OsString]) -> Answered {
    let Some(parsed) = read_line(words) else { return Answered { document: None, code: REFUSED } };
    match parsed.text("govern_action") {
        Some("prepare") => govern::prepare::answered(&parsed),
        Some("apply") => govern::apply::answered(&parsed),
        _ => {
            let _ = not_yet_available();
            Answered { document: None, code: NOT_PORTED }
        }
    }
}

/// Run a `saw govern` line on this process's streams. Gives its exit.
pub fn govern_on_streams(words: &[OsString]) -> ExitCode {
    match read_line(words) {
        Some(parsed) => govern::run(&parsed).unwrap_or_else(not_yet_available),
        None => ExitCode::from(REFUSED),
    }
}

/// Run a `saw scan` line on this process's streams. Gives its exit status.
pub fn scan_on_streams(words: &[OsString]) -> u8 {
    match read_line(words) {
        Some(parsed) => scan::scanned_into(&parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal(), &|_, _| {}),
        None => REFUSED,
    }
}

/// Read a saw command line as `saw` reads it, then give the watcher's reminder. None for a line
/// saw refuses, one that asks for help or the version.
fn read_line(words: &[OsString]) -> Option<Parsed> {
    let words: Vec<SurrogateText> = words.iter().map(|word| os_text(word)).collect();
    match arguments::parse(&commands::root(), &words) {
        Ok(Outcome::Run(parsed)) => {
            remind_of_the_watcher(&parsed);
            Some(parsed)
        }
        Ok(_) => None,
        Err(refused) => {
            say_refused(&refused);
            None
        }
    }
}

/// Say which PATH entries name no absolute folder, once saw has taken them out of every program
/// it starts.
pub fn say_path_left_out(left_out: &LeftOut) {
    if !left_out.not_absolute.is_empty() {
        let shown: Vec<String> = left_out.not_absolute.iter().map(|entry| format!("'{entry}'")).collect();
        eprintln!("saw: PATH names the folder saw runs in ({}). saw removed it for every program it starts. Use absolute folders in PATH.", shown.join(", "));
    }
}

/// Print the watcher's reminder on stderr before any command but `saw watch`.
pub fn remind_of_the_watcher(parsed: &Parsed) {
    if !matches!(command_name(parsed), "" | "watch")
        && let Some(line) = watcher_reminder(&Environment::from_process())
    {
        eprintln!("{line}");
    }
}

/// Name the command a parsed line runs, reading an alias for the command it stands for, empty for
/// none.
pub fn command_name(parsed: &Parsed) -> &'static str {
    let (command, _) = commands::command_at(&commands::root(), &parsed.command[..parsed.command.len().min(1)]);
    if parsed.command.is_empty() { "" } else { command.name }
}

/// Say on stderr how the refused command is used and what is wrong with the line.
pub fn say_refused(refused: &Refused) {
    let path: Vec<String> = refused.prog.split(' ').skip(1).map(String::from).collect();
    let (command, prog) = commands::command_at(&commands::root(), &path);
    eprint!("{}", help::usage_text(&command, &prog, terminal::columns(&Environment::from_process())));
    eprintln!("{}: error: {}", refused.prog, refused.message);
}

/// Say on stderr that this build does not run the command. Gives the matching exit.
pub fn not_yet_available() -> ExitCode {
    eprintln!("saw: this command is not yet available in this build");
    ExitCode::from(NOT_PORTED)
}
