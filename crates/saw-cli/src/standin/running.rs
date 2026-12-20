//! Runs the real git or gh in place of the stand-in.

use std::env;
use std::ffi::OsString;
use std::path::Path;

use saw_git::folder_guard::RunWith;
use saw_platform::programs::in_place::run_in_place_of_this_process;
use saw_present::standin_messages::{could_not_be_checked, could_not_run, program_not_found};

use super::found_programs::which;

const NOT_RUN: i32 = 127;
const REFUSED: i32 = 2;
const CEILING_VARIABLE: &str = "GIT_CEILING_DIRECTORIES";

/// Run git on the repository saw judged, with the settings and environment that keep its programs from starting.
pub fn run_real_with(real: &Path, args: &[String], run_with: &RunWith) -> i32 {
    let (args, mut environment) = (run_with.pin.as_ref().map_or(args, |pin| &pin.place.args), run_with.environment.clone());
    if let Some(pin) = &run_with.pin {
        let had = env::var_os(CEILING_VARIABLE).map(|had| had.into_string());
        let Some(ceiling) = had.transpose().ok().and_then(|had| pin.ceiling_variable(had.as_deref())) else { return refused() };
        environment.extend(ceiling);
        if env::set_current_dir(&pin.place.folder).is_err() || !pin.still_holds() {
            return refused();
        }
    }
    let every: Vec<OsString> = run_with.arguments.iter().chain(args).map(OsString::from).collect();
    could_not_start(real, run_in_place_of_this_process(real, &every, &environment))
}

/// Say git did not run: the folder it would start in is not the one saw checked.
fn refused() -> i32 {
    eprintln!("{}", could_not_be_checked("git"));
    REFUSED
}

/// Run the real program as typed. Gives the exit code of a program that could not start.
pub fn run_real(real: &Path, args: &[String]) -> i32 {
    let every: Vec<OsString> = args.iter().map(OsString::from).collect();
    could_not_start(real, run_in_place_of_this_process(real, &every, &[]))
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

fn could_not_start(real: &Path, error: std::io::Error) -> i32 {
    eprintln!("{}", could_not_run(&real.display().to_string(), &error.to_string()));
    NOT_RUN
}
