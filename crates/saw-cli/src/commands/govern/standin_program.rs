//! Finds saw's git stand-in beside the running saw, and names this saw by its full path.

use std::env;
use std::path::PathBuf;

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
