//! Finds the real git, gh and saw: the full path a placer set, else the first on PATH that is not a
//! stand-in, never in a folder PATH names by a path that is not a full one.

use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_git::handed_over::{CameBack, came_back, last_that_came_back};
use saw_git::{REAL_GIT_SETTING, is_standin, real_program};
use saw_platform::env::Environment;
use saw_platform::files::{identity, FileId, Follow};
use saw_platform::programs::on_path::file_names;
use saw_present::standin_messages::{came_back_and_no_other, names_a_standin, not_a_full_path, real_program_not_found};

#[cfg(windows)]
use saw_platform::programs::on_path::DEFAULT_PATHEXT;

/// Find saw: the placer's full path to it, else the first on PATH.
pub fn real_saw() -> Option<PathBuf> {
    placed_program("SAW_BIN", "saw").or_else(|| which("saw", None))
}

/// Find the real git or gh: the placer's full path to it, else the first on PATH that is neither a
/// git stand-in under any name nor a program that came back to one.
pub fn real_tool(tool: &str) -> Option<PathBuf> {
    let setting = if tool == "git" { REAL_GIT_SETTING } else { "SAW_REAL_GH" };
    let environment = Environment::from_process();
    let placed = placed_program(setting, tool).filter(|placed| !naming_a_standin(setting, tool, placed));
    let said = placed.as_ref().map_or(CameBack::No, |placed| came_back(placed, environment.os_variables()));
    let on_path = || real_program(tool, environment.os_variables());
    match said {
        CameBack::No => placed.or_else(on_path),
        CameBack::Often => on_path().or(placed),
        CameBack::Certainly => on_path(),
    }
}

/// Say why no real git or gh was found, naming the program that came back when one did.
pub fn why_not_found(tool: &str) -> String {
    let environment = Environment::from_process();
    last_that_came_back(environment.os_variables()).map_or_else(|| real_program_not_found(tool), |program| came_back_and_no_other(tool, &program.to_string_lossy()))
}

/// Tell whether a placed program is a git stand-in, named once on stderr when it is.
fn naming_a_standin(setting: &'static str, program: &str, placed: &Path) -> bool {
    if !is_standin(placed) {
        return false;
    }
    static SAID: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    say_once(&SAID, setting, || names_a_standin(setting, program));
    true
}

/// Read the full path to a program a placer set in a variable, when it names a file. A path that
/// is not a full one is not used, and is named once on stderr.
fn placed_program(setting: &'static str, program: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env::var_os(setting).filter(|value| !value.is_empty())?);
    if !path.is_absolute() {
        say_once_not_a_full_path(setting, program);
        return None;
    }
    path.is_file().then_some(path)
}

fn say_once_not_a_full_path(setting: &'static str, program: &str) {
    static SAID: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    say_once(&SAID, setting, || not_a_full_path(setting, program));
}

/// Print a message about a setting on stderr the first time it is said in this process.
fn say_once(said: &Mutex<Vec<&'static str>>, setting: &'static str, message: impl FnOnce() -> String) {
    let mut said = said.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !said.contains(&setting) {
        said.push(setting);
        eprintln!("{}", message());
    }
}

/// Find a program in the full folders on PATH, passing over one folder and never naming the
/// stand-in under any name.
pub fn which(program: &str, skip_dir: Option<&Path>) -> Option<PathBuf> {
    let me = env::current_exe().ok().and_then(|path| file_id(&path));
    let skipped = skip_dir.and_then(file_id);
    let names = program_file_names(program);
    for dir in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
        if !dir.is_absolute() {
            continue;
        }
        if skipped.is_some() && file_id(&dir) == skipped {
            continue;
        }
        for candidate in names.iter().map(|name| dir.join(name)).filter(|candidate| candidate.is_file()) {
            match file_id(&candidate) {
                Some(found) if Some(found) != me => return Some(candidate),
                _ => continue,
            }
        }
    }
    None
}

fn file_id(path: &Path) -> Option<FileId> {
    identity(path, Follow::Links).ok()
}

/// List the file names a program can have in a folder on PATH.
#[cfg(not(windows))]
fn program_file_names(program: &str) -> Vec<String> {
    file_names(program, false, "")
}

/// List the file names a program can have in a folder on PATH, by the endings `PATHEXT` lists.
#[cfg(windows)]
fn program_file_names(program: &str) -> Vec<String> {
    let listed = env::var("PATHEXT").ok().filter(|value| !value.is_empty());
    file_names(program, true, &listed.as_deref().unwrap_or(DEFAULT_PATHEXT).to_lowercase())
}
