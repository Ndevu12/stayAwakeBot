//! Places the stand-in for terminals, says whether it is placed, and takes it back out:
//! `saw govern install`, `status` and `uninstall` run these by the stand-in's own name.

mod shell_files;
mod startup_files;

use std::env;
use std::fs;
use std::path::Path;

use saw_platform::programs::placed_link::place_link;
use saw_platform::sandbox::write::{make_folder, remove_file, replace, AtALink, Mode};
use saw_present::standin_messages::placing::{
    checking_in_terminals, could_not_change, could_not_create, could_not_write, not_installed, not_on_for_your_shell, now_checking, nowhere_to_install, on_for_new_shells, saw_not_found,
    standin_not_found, taken_back, terminals_not_available, turn_on_now,
};

use super::found_programs::{real_saw, which};
use shell_files::{activate_path, activate_text, change_in_place, shim_dir, with_block, without_block};

const SHIM_NAMES: [&str; 2] = ["git", "gh"];
const NOT_PLACED: i32 = 1;
const UNKNOWN_ACTION: i32 = 2;
/// Whether a shell's startup files can turn the stand-in on for new terminals.
const SHELL_FILES_TURN_ON_TERMINALS: bool = cfg!(unix);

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

/// Place links named git and gh to the stand-in, write the activate file and turn it on in each
/// shell startup file, recording saw by a full path to one that exists.
fn install(saw: Option<String>) -> i32 {
    if !SHELL_FILES_TURN_ON_TERMINALS {
        eprintln!("{}", terminals_not_available());
        return NOT_PLACED;
    }
    let named = saw.filter(|path| Path::new(path).is_absolute() && Path::new(path).is_file());
    let Some(saw) = named.or_else(|| real_saw().filter(|found| found.is_absolute()).map(|found| found.to_string_lossy().into_owned())) else {
        eprintln!("{}", saw_not_found());
        return NOT_PLACED;
    };
    let Ok(me) = env::current_exe() else {
        eprintln!("{}", standin_not_found());
        return NOT_PLACED;
    };
    let (Some(shim), Some(activate)) = (shim_dir(), activate_path()) else {
        eprintln!("{}", nowhere_to_install());
        return NOT_PLACED;
    };
    if make_folder(&shim, None).is_err() {
        eprintln!("{}", could_not_create(&shim.display().to_string()));
        return NOT_PLACED;
    }
    let mut placed = Vec::new();
    for name in SHIM_NAMES {
        let link = shim.join(name);
        let _ = remove_file(&link);
        if which(name, Some(&shim)).is_some() && place_link(&me, &link).is_ok() {
            placed.push(name);
        }
    }
    if replace(&activate, activate_text(&shim, &saw).as_bytes(), Mode::AsAPlainWrite, AtALink::Replace).is_err() {
        eprintln!("{}", could_not_write(&activate.display().to_string()));
        return NOT_PLACED;
    }
    println!("{}", now_checking(&placed));
    let mut code = 0;
    for rc in startup_files::to_turn_on() {
        let shown = rc.display().to_string();
        match change_in_place(&rc, |content| with_block(content, &activate)) {
            Ok(_) => println!("{}", on_for_new_shells(&shown)),
            Err(error) => {
                eprintln!("{}", could_not_change(&shown, &error.to_string()));
                code = NOT_PLACED;
            }
        }
    }
    println!("{}", turn_on_now(&activate.display().to_string()));
    if let Some(shell) = startup_files::shell_without_a_file() {
        eprintln!("{}", not_on_for_your_shell(&shell));
    }
    code
}

/// Take out the links, the activate file and saw's block in each shell startup file.
fn uninstall() -> i32 {
    if let Some(shim) = shim_dir() {
        for name in SHIM_NAMES {
            let _ = remove_file(&shim.join(name));
        }
        let _ = fs::remove_dir(&shim);
    }
    if let Some(activate) = activate_path() {
        let _ = remove_file(&activate);
    }
    let (mut cleaned, mut code) = (0, 0);
    for rc in startup_files::every() {
        match change_in_place(&rc, without_block) {
            Ok(changed) => cleaned += usize::from(changed),
            Err(error) => {
                eprintln!("{}", could_not_change(&rc.display().to_string(), &error.to_string()));
                code = NOT_PLACED;
            }
        }
    }
    println!("{}", taken_back(cleaned));
    code
}

/// Say which tools are placed for terminals, and whether this shell has the check on.
fn status() -> i32 {
    let placed: Vec<&str> = shim_dir().map(|shim| SHIM_NAMES.into_iter().filter(|name| shim.join(name).symlink_metadata().is_ok()).collect()).unwrap_or_default();
    if placed.is_empty() {
        println!("{}", not_installed());
    } else {
        println!("{}", checking_in_terminals(&placed, env::var_os("SAW_GOVERN_SYSTEM").is_some()));
    }
    0
}
