//! Gives a program saw itself starts a PATH where no stand-in checks what it runs.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use saw_platform::programs::placed_copy::path_without_turned_on_folders;
use saw_platform::search_paths::PATH;

use crate::program::{is_a_script, leads_to_the_standin, names};

const TOOLS: [&str; 2] = ["git", "gh"];

/// Take the folders whose copies check out of PATH, and put each other one with saw's stand-in last. Each folder where git or gh is a
/// script comes just before those, and a script that runs the same name reaches the real program.
pub fn leave_out_checking_folders(environment: &mut BTreeMap<OsString, OsString>) {
    let Some(path) = environment.get(OsStr::new(PATH)) else { return };
    let left = path_without_turned_on_folders(path);
    let in_any = |folder: &Path, holds: fn(&Path, &str, &BTreeMap<OsString, OsString>) -> bool| TOOLS.iter().any(|tool| holds(folder, tool, environment));
    let (saws, rest): (Vec<PathBuf>, Vec<PathBuf>) = std::env::split_paths(&left).partition(|folder| in_any(folder, leads_to_the_standin));
    if saws.is_empty() && left == *path {
        return;
    }
    let (scripts, others): (Vec<PathBuf>, Vec<PathBuf>) = rest.into_iter().partition(|folder| in_any(folder, runs_a_script));
    let reordered = std::env::join_paths(others.into_iter().chain(scripts).chain(saws)).unwrap_or(left);
    environment.insert(PATH.into(), reordered);
}

fn runs_a_script(folder: &Path, tool: &str, environment: &BTreeMap<OsString, OsString>) -> bool {
    names(tool, environment).iter().map(|name| folder.join(name)).find(|file| file.is_file()).is_some_and(|file| is_a_script(&file))
}
