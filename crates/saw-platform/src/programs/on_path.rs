//! Finds a program on PATH without ever looking in the working folder.

use std::io;
use std::path::{Path, PathBuf};

use crate::env::Environment;
use crate::search_paths::{is_absolute, search_folder, variable, HOST_DEFAULT_PATH, PATH};
use crate::system_programs::is_runnable;

pub const PATHEXT: &str = "PATHEXT";
pub const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// Find a program in the absolute folders of a PATH, or check one named by an absolute path. Takes
/// its name, PATH's value, whether the rules are Windows', PATHEXT's value and the test for a
/// runnable file. Returns the first match, or none.
pub fn find_program(name: &str, path: &str, windows: bool, pathext: &str, runnable: &dyn Fn(&str) -> bool) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if name.contains('/') || (windows && name.contains('\\')) {
        if !is_absolute(name, windows) {
            return None;
        }
        return file_names(name, windows, pathext).into_iter().find(|candidate| runnable(candidate));
    }
    let separator = if windows { ';' } else { ':' };
    for entry in path.split(separator) {
        let Some(folder) = search_folder(entry, windows) else { continue };
        for candidate_name in file_names(name, windows, pathext) {
            let candidate = if windows {
                format!("{}\\{candidate_name}", folder.trim_end_matches(['\\', '/']))
            } else if folder.ends_with('/') {
                format!("{folder}{candidate_name}")
            } else {
                format!("{folder}/{candidate_name}")
            };
            if runnable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Find a program in the absolute folders of saw's PATH. Takes its name and saw's environment.
/// Returns its path, or none.
pub fn program_on_path(name: &str, env: &Environment) -> Option<PathBuf> {
    let variables = env.variables();
    let path = variable(variables, PATH).unwrap_or(HOST_DEFAULT_PATH);
    let pathext = variable(variables, PATHEXT).unwrap_or(DEFAULT_PATHEXT);
    find_program(name, path, cfg!(windows), pathext, &|candidate| runnable_file(Path::new(candidate))).map(PathBuf::from)
}

/// Name a program by the absolute path saw starts it from. Takes the program and saw's
/// environment. Returns the path, or a not-found error.
pub fn resolved(program: &Path, env: &Environment) -> io::Result<PathBuf> {
    let found = match program.to_str() {
        Some(name) => program_on_path(name, env),
        None => (program.is_absolute() && runnable_file(program)).then(|| program.to_path_buf()),
    };
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} was not found in an absolute PATH folder", program.display())))
}

/// List the file names a program can have in a folder: the name as given when it ends in an
/// extension PATHEXT lists or the rules are not Windows', else the name with each of them.
pub fn file_names(name: &str, windows: bool, pathext: &str) -> Vec<String> {
    if !windows {
        return vec![name.to_string()];
    }
    let extensions: Vec<&str> = pathext.split(';').filter(|extension| !extension.is_empty()).collect();
    let lowered = name.to_lowercase();
    if extensions.iter().any(|extension| lowered.ends_with(&extension.to_lowercase())) {
        return vec![name.to_string()];
    }
    extensions.iter().map(|extension| format!("{name}{extension}")).collect()
}

/// Tell whether a path is a file this process may run.
pub fn runnable_file(candidate: &Path) -> bool {
    std::fs::metadata(candidate).is_ok_and(|found| found.is_file()) && is_runnable(candidate)
}
