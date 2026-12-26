//! Finds saw's git stand-in beside the running saw or where it is installed, and names this saw by
//! its full path.

use std::env;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::own_search_path::for_lookups;
use saw_platform::programs::on_path::program_on_path;

const STANDIN_NAME: &str = "saw-git-standin";

/// Find the stand-in in the folder the running saw is in, none when it is missing.
pub fn standin_beside_this_saw() -> Option<PathBuf> {
    let saw = env::current_exe().ok()?;
    let standin = saw.parent()?.join(format!("{STANDIN_NAME}{}", env::consts::EXE_SUFFIX));
    standin.is_file().then_some(standin)
}

/// Name the running saw by its full path, none when it cannot be told.
pub fn this_saw() -> Option<PathBuf> {
    env::current_exe().ok().filter(|saw| saw.is_absolute() && saw.is_file())
}

/// Find the installed stand-in: the file `SAW_STANDIN_BIN` names, else the one beside the running
/// saw, else the first on PATH, none for one not installed.
pub fn installed_standin(environment: &Environment) -> Option<PathBuf> {
    if let Some(named) = environment.get("SAW_STANDIN_BIN") {
        return Path::new(&named).is_file().then(|| PathBuf::from(named));
    }
    let names: &[&str] = if cfg!(windows) { &["saw-git-standin.exe", STANDIN_NAME] } else { &[STANDIN_NAME] };
    standin_beside_this_saw().or_else(|| names.iter().find_map(|name| program_on_path(name, &for_lookups(environment))))
}
