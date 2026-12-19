//! `saw govern let-in`: the command line it accepts.

use std::collections::HashMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::PathBuf;

use saw_domains::govern::held_commands;
use saw_platform::env::{environment_key, Environment};
use saw_platform::programs::ExitCode;
use saw_platform::programs::attached::waited_in;
use saw_present::standin_messages::let_in_command::{checking_again, could_not_run_in, held_command_dropped, needs_a_terminal, nothing_held};
use saw_present::standin_messages::placing::standin_not_available;

use super::standin_program::{standin_beside_this_saw, this_saw};
use crate::arguments::{Command, Opt, Parsed};
use crate::commands::hook::show_status::account_git;

const DID_NOT_RUN: u8 = 4;
const ENDED_BY_A_SIGNAL: u8 = 1;
/// The variables the stand-in is not handed: a placer's holding folder, a decision made ahead and
/// a tool named for it.
const NOT_HANDED_ON: [&str; 3] = ["SAW_GOVERN_HOLDING", "SAW_GOVERN_DECISION", "SAW_STANDIN_TOOL"];

/// Return the `govern let-in` command.
pub fn command() -> Command {
    Command {
        name: "let-in",
        help: Some("review an update saw held where no one could be asked, and let it in"),
        description: "Run again, in this terminal, the command whose update saw held where no one could be asked. saw checks it again and asks you whether to let it in: yes for a suspicious update, the folder's name for an infected one. It needs a person at a terminal.",
        examples: &[
            ("saw govern let-in", "review the update held here"),
            ("saw govern let-in --repo ~/code/app", "review one held for another folder"),
        ],
        options: vec![
            Opt::value(&["--repo"], "repo", None, "any folder in the repository the update was held for").defaulting_to("."),
        ],
        ..Command::default()
    }
}

/// Run again, through the stand-in and attached to this terminal, the command whose update saw
/// held where no one could be asked. Gives the stand-in's exit code.
pub fn run(parsed: &Parsed) -> ExitCode {
    let given = PathBuf::from(parsed.text("repo").unwrap_or("."));
    let folder = fs::canonicalize(&given).unwrap_or(given);
    let environment = Environment::from_process();
    let Ok(git) = account_git(&environment) else {
        eprintln!("{}", nothing_held(&folder.to_string_lossy()));
        return ExitCode::from(DID_NOT_RUN);
    };
    let Some(held) = held_commands::read(&environment, &git, &folder) else {
        eprintln!("{}", nothing_held(&held_commands::repository_of(&git, &folder).to_string_lossy()));
        return ExitCode::from(DID_NOT_RUN);
    };
    if let Some(why) = held_commands::refusal_to_run(&held, &environment_variables()) {
        held_commands::drop(&held);
        eprintln!("{}", held_command_dropped(why));
        return ExitCode::from(DID_NOT_RUN);
    }
    if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        eprintln!("{}", needs_a_terminal());
        return ExitCode::from(DID_NOT_RUN);
    }
    let Some(standin) = standin_beside_this_saw() else {
        eprintln!("{}", standin_not_available());
        return ExitCode::from(DID_NOT_RUN);
    };
    eprintln!("{}", checking_again(&held.command));
    let set: Vec<(String, OsString)> = this_saw().map(|own| ("SAW_BIN".to_string(), own.into_os_string())).into_iter().collect();
    let given: Vec<OsString> = held.command.iter().map(OsString::from).collect();
    let ran = waited_in(&standin, &given, &held.ran_in, &NOT_HANDED_ON, &set);
    let code = match ran {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}", could_not_run_in(&held.ran_in.to_string_lossy(), &error.to_string()));
            return ExitCode::from(DID_NOT_RUN);
        }
    };
    held_commands::clear(&environment, &git, &folder, &held);
    ExitCode::from(code.and_then(|code| u8::try_from(code).ok()).unwrap_or(ENDED_BY_A_SIGNAL))
}

/// Read this process's environment, each name spelled the way this system compares names.
pub fn environment_variables() -> HashMap<String, String> {
    env::vars_os().map(|(name, value)| (environment_key(&name).to_string_lossy().into_owned(), value.to_string_lossy().into_owned())).collect()
}
