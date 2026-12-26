//! Runs the real git or gh in place of the stand-in.

use std::env;
use std::ffi::OsString;
use std::path::Path;

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::typed_command::take_environment;
use saw_git::folder_guard::{lands_where_judged, Pin, RunWith};
use saw_git::handed_over::{HANDED_OVER_TO, handing_over_to, kept_by_process};
use saw_git::is_a_script;
use saw_platform::env::Environment;
use saw_platform::programs::in_place::run_in_place_of_this_process;
use saw_present::standin_messages::{could_not_be_checked, could_not_run, program_not_found};

use super::found_programs::which;

const NOT_RUN: i32 = 127;
const REFUSED: i32 = 2;

/// Run git on the repository saw judged, with the settings and environment that keep its programs from starting.
pub fn run_real_with(real: &Path, args: &[String], run_with: &RunWith) -> i32 {
    let args = run_with.pin.as_ref().map(|pin| &pin.place.args).or(run_with.line.as_ref()).map_or(args, Vec::as_slice);
    if run_with.pin.as_ref().is_some_and(|pin| env::set_current_dir(&pin.place.folder).is_err() || !pin.still_holds() || !git_lands_where_judged(real, pin)) {
        return refused();
    }
    let every: Vec<OsString> = run_with.arguments.iter().chain(args).map(OsString::from).collect();
    start(real, &every, &run_with.environment)
}

/// Ask git, from the folder it is about to start in and without the folder's programs, whether it finds what was judged.
fn git_lands_where_judged(real: &Path, pin: &Pin) -> bool {
    let Ok(environ) = super::environment() else { return false };
    let (left, _taken) = take_environment(&environ);
    lands_where_judged(&Reads::new(&left).running(real), Path::new("."), &pin.place.args, &environ, &pin.judgement)
}

/// Say git did not run: the folder it would start in is not the one saw checked.
fn refused() -> i32 {
    refused_for("git")
}

/// Refuse a command, saying it could not be checked. Gives the exit code.
pub fn refused_for(tool: &str) -> i32 {
    eprintln!("{}", could_not_be_checked(tool));
    REFUSED
}

/// Run the real program with these exact arguments. Gives the exit code of a program that could
/// not start.
pub fn run_real_bytes(real: &Path, args: &[OsString]) -> i32 {
    start(real, args, &[])
}

/// Run the program of the name the stand-in was run under with these exact arguments, found on
/// PATH outside the stand-in's own folder. Gives the exit code.
pub fn passthrough_bytes(argv: &[OsString]) -> i32 {
    let name = argv.first().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let base = Path::new(&name).file_name().and_then(|name| name.to_str()).unwrap_or("git").to_string();
    match which(&base, env::current_exe().ok().as_deref().and_then(Path::parent)) {
        Some(real) => run_real_bytes(&real, &argv[1..]),
        None => {
            eprintln!("{}", program_not_found(&base));
            NOT_RUN
        }
    }
}

/// Run the real program as typed. Gives the exit code of a program that could not start.
pub fn run_real(real: &Path, args: &[String]) -> i32 {
    let every: Vec<OsString> = args.iter().map(OsString::from).collect();
    start(real, &every, &[])
}

/// Run the program of the name the stand-in was run under, found on PATH outside the stand-in's
/// own folder. Gives the exit code of one that could not start or was not found.
pub fn passthrough_raw(argv: &[String]) -> i32 {
    let name = argv.first().map(String::as_str).unwrap_or("");
    let base = Path::new(name).file_name().and_then(|name| name.to_str()).unwrap_or("git");
    match which(base, env::current_exe().ok().as_deref().and_then(Path::parent)) {
        Some(real) => run_real(&real, &argv[1..]),
        None => {
            eprintln!("{}", program_not_found(base));
            NOT_RUN
        }
    }
}

/// Give the variables to set for the real program, with the programs handed over to.
pub fn variables_for(real: &Path, environment: &[(String, String)]) -> Vec<(String, OsString)> {
    let process = Environment::from_process();
    let handed_over = handing_over_to(real, process.os_variables());
    if is_a_script(real) {
        kept_by_process::keep(process.os_variables(), &handed_over);
    }
    let given = environment.iter().map(|(name, value)| (name.clone(), OsString::from(value)));
    given.chain([(HANDED_OVER_TO.to_string(), handed_over)]).collect()
}

fn start(real: &Path, args: &[OsString], environment: &[(String, String)]) -> i32 {
    let error = run_in_place_of_this_process(real, args, &variables_for(real, environment));
    eprintln!("{}", could_not_run(&real.display().to_string(), &error.to_string()));
    NOT_RUN
}
