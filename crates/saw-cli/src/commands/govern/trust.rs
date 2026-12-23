//! `saw govern trust`: the command line it accepts.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use saw_domains::govern::keeping_settings::{decline, fingerprint_of, forget, is_kept, keep};
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;
use saw_platform::sandbox::paths::real_path;
use saw_present::standin_messages::keeping_settings as said;

use crate::arguments::{Command, Opt, Parsed};

const CLEAN: u8 = 0;
const DID_NOT_RUN: u8 = 4;
const KEEPING_ANSWERS: [&str; 2] = ["y", "yes"];

/// Return the `govern trust` command.
pub fn command() -> Command {
    Command {
        name: "trust",
        help: Some("keep the git settings a repository sets for itself"),
        description: "Show the programs a repository's own git settings start, such as its hooks, filters and fsmonitor, and ask whether to keep them. When saw runs git in that repository itself, kept settings stay in force. Settings you have not kept do not start. saw asks again when they change. `--forget` stops keeping them. Keeping them needs a person at a terminal.",
        examples: &[
            ("saw govern trust", "keep this folder's settings"),
            ("saw govern trust --forget --repo ~/code/app", "stop keeping them"),
        ],
        options: vec![
            Opt::value(&["--repo"], "repo", None, "any folder in the repository").defaulting_to("."),
            Opt::flag(&["--forget"], "forget", "stop keeping the repository's settings"),
        ],
        ..Command::default()
    }
}

/// Show the programs a repository's own git settings start and ask the person at a terminal
/// whether to keep them, or stop keeping them with `--forget`. Gives the exit code.
pub fn run(parsed: &Parsed) -> ExitCode {
    let given = PathBuf::from(parsed.text("repo").unwrap_or("."));
    let environment = Environment::from_process();
    let found = match fingerprint_of(&environment, &given) {
        Ok(Some(found)) => found,
        Ok(None) => return said_and(&said::not_in_a_repository(&real_path(&given).display().to_string()), DID_NOT_RUN),
        Err(why) => return said_and(&said::settings_unreadable(&why), DID_NOT_RUN),
    };
    let folder = shown(&found.folder);
    if parsed.flag("forget") {
        return said_and(&said::forgotten(&folder, forget(&environment, &found.repository)), CLEAN);
    }
    if found.has_nothing_to_keep() {
        return said_and(&said::nothing_to_keep(&folder), CLEAN);
    }
    if is_kept(&environment, &found) {
        return said_and(&said::kept_already(&folder), CLEAN);
    }
    if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        return said_and(said::needs_a_terminal(), DID_NOT_RUN);
    }
    eprintln!("{}", said::settings_run(&found.named()));
    if let Some(hooks) = found.hooks_folder() {
        eprintln!("{}", said::hooks_are_in(hooks));
    }
    eprint!("{}", said::keep_them());
    let _ = io::stderr().flush();
    if !KEEPING_ANSWERS.contains(&answer().as_str()) {
        decline(&environment, &found);
        return said_and(said::not_kept(), DID_NOT_RUN);
    }
    if !keep(&environment, &found) {
        return said_and(said::not_recorded(), DID_NOT_RUN);
    }
    said_and(said::kept(), CLEAN)
}

/// Read the line the person typed, trimmed and in lower case, empty at the end of input.
fn answer() -> String {
    let mut typed = Vec::new();
    if io::stdin().lock().read_until(b'\n', &mut typed).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&typed).trim().to_lowercase()
}

fn shown(folder: &Path) -> String {
    folder.display().to_string()
}

fn said_and(line: &str, code: u8) -> ExitCode {
    eprintln!("{line}");
    ExitCode::from(code)
}
