//! Places the stand-in for terminals, says whether it is placed, and takes it back out:
//! `saw govern install`, `status` and `uninstall` run these by the stand-in's own name.

mod on_users_path;
mod shell_files;
mod startup_files;
mod stored_paths;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::handed_over::kept_by_process;
use saw_platform::env::Environment;
use saw_platform::programs::placed_copy::{place_copy, remove_copy};
use saw_platform::programs::placed_link::place_link;
use saw_platform::sandbox::write::make_folder;
use saw_present::standin_messages::placing::{could_not_create, could_not_write, not_installed, nowhere_to_install, saw_not_found, standin_not_found};

use super::found_programs::{real_saw, which};
use shell_files::shim_dir;

const SHIM_NAMES: [&str; 2] = ["git", "gh"];
const NOT_PLACED: i32 = 1;
const UNKNOWN_ACTION: i32 = 2;
/// Whether the user's stored PATH puts the stand-in in front of git, in place of shell startup files.
const THROUGH_THE_USERS_PATH: bool = cfg!(windows);
const HOME_VARIABLE: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// Run a placement action with its arguments. Gives the exit code.
pub fn manage(action: &str, args: &[String]) -> i32 {
    match action {
        "install" => install(flag_value(args, "--saw")),
        "status" => status(),
        "uninstall" => uninstall(),
        _ => UNKNOWN_ACTION,
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).cloned()
}

/// Place the stand-in under the names git and gh, and put it in front of them in new terminals.
fn install(saw: Option<String>) -> i32 {
    let named = saw.filter(|path| Path::new(path).is_absolute() && Path::new(path).is_file());
    let Some(saw) = named.or_else(|| real_saw().filter(|found| found.is_absolute()).map(|found| found.to_string_lossy().into_owned())) else {
        eprintln!("{}", saw_not_found());
        return NOT_PLACED;
    };
    let Ok(me) = env::current_exe() else {
        eprintln!("{}", standin_not_found());
        return NOT_PLACED;
    };
    let Some(shim) = shim_dir() else {
        eprintln!("{}", nowhere_to_install(HOME_VARIABLE));
        return NOT_PLACED;
    };
    if make_folder(&shim, None).is_err() {
        eprintln!("{}", could_not_create(&shim.display().to_string()));
        return NOT_PLACED;
    }
    let tools = SHIM_NAMES.map(|tool| (tool, place(&me, &shim, tool)));
    if THROUGH_THE_USERS_PATH {
        return on_users_path::turn_on(&shim, &saw, &tools);
    }
    let placed: Vec<&str> = tools.into_iter().filter(|(_, placed)| *placed == Placed::Done).map(|(tool, _)| tool).collect();
    shell_files::turn_on(&shim, &saw, &placed)
}

/// Whether the stand-in stands at a tool's name in its folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    Done,
    NotWritten,
    /// The tool is not on this machine.
    NoSuchTool,
}

/// Put the stand-in at a tool's name in its folder when terminals find the tool, else take it from there.
fn place(standin: &Path, shim: &Path, tool: &str) -> Placed {
    let at = placed_at(shim, tool);
    let found = which(tool, Some(shim)).is_some() || (THROUGH_THE_USERS_PATH && on_users_path::has_a_use(shim, tool));
    if !found || !THROUGH_THE_USERS_PATH {
        let _ = remove_copy(&at);
    }
    if !found {
        return Placed::NoSuchTool;
    }
    let done = if THROUGH_THE_USERS_PATH { place_copy(standin, &at) } else { place_link(standin, &at) };
    if done.is_err() {
        eprintln!("{}", could_not_write(&at.display().to_string()));
        return Placed::NotWritten;
    }
    Placed::Done
}

fn placed_at(shim: &Path, tool: &str) -> PathBuf {
    shim.join(format!("{tool}{}", env::consts::EXE_SUFFIX))
}

/// Take the stand-in back out of new terminals, then remove it.
fn uninstall() -> i32 {
    kept_by_process::remove_every(Environment::from_process().os_variables());
    if THROUGH_THE_USERS_PATH {
        let Some(shim) = shim_dir() else {
            eprintln!("{}", nowhere_to_install(HOME_VARIABLE));
            return NOT_PLACED;
        };
        return on_users_path::turn_off(&shim);
    }
    if let Some(shim) = shim_dir() {
        for tool in SHIM_NAMES {
            let _ = remove_copy(&placed_at(&shim, tool));
        }
        let _ = fs::remove_dir(&shim);
    }
    shell_files::turn_off()
}

/// Say which tools are placed for terminals, and which terminals have the check on.
fn status() -> i32 {
    let placed = |shim: &Path| SHIM_NAMES.into_iter().filter(|tool| placed_at(shim, tool).symlink_metadata().is_ok()).collect::<Vec<_>>();
    match shim_dir().map(|shim| (placed(&shim), shim)) {
        Some((placed, shim)) if !placed.is_empty() && THROUGH_THE_USERS_PATH => on_users_path::say_status(&shim),
        Some((placed, _)) if !placed.is_empty() => shell_files::say_status(&placed),
        _ => println!("{}", not_installed()),
    }
    0
}
