//! Gives a program saw itself starts a PATH where no stand-in checks what it runs.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use saw_platform::programs::placed_copy::path_without_turned_on_folders;
use saw_platform::search_paths::PATH;

use crate::program::{is_a_script, names};

/// Take the folders whose copies check out of PATH. Each folder where git or gh is a script then
/// comes after the others, and a script that runs the same name reaches the real program.
pub fn leave_out_checking_folders(environment: &mut BTreeMap<OsString, OsString>) {
    let Some(path) = environment.get(OsStr::new(PATH)) else { return };
    let left = path_without_turned_on_folders(path);
    if left == *path {
        return;
    }
    let (scripts, others): (Vec<PathBuf>, Vec<PathBuf>) =
        std::env::split_paths(&left).partition(|folder| ["git", "gh"].iter().any(|tool| runs_a_script(folder, tool, environment)));
    let reordered = std::env::join_paths(others.into_iter().chain(scripts)).unwrap_or(left);
    environment.insert(PATH.into(), reordered);
}

fn runs_a_script(folder: &Path, tool: &str, environment: &BTreeMap<OsString, OsString>) -> bool {
    names(tool, environment).iter().map(|name| folder.join(name)).find(|file| file.is_file()).is_some_and(|file| is_a_script(&file))
}
