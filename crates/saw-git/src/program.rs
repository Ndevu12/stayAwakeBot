//! Finds the git or gh saw runs: the first on PATH that is not a git stand-in.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

use saw_platform::os_text::{os_string_of_text, os_text};
use saw_platform::search_paths::{os_variable, HOST_DEFAULT_PATH, HOST_PATH_SEPARATOR, PATH};
use saw_platform::system_programs::is_runnable;

pub const STANDIN_MARK: &[u8] = b"saw-govern-standin";
const STANDIN_PROGRAMS: &[&str] = &["saw-git-standin", "saw-git-standin.exe"];
const HEAD_BYTES: u64 = 512;

#[cfg(windows)]
use saw_platform::programs::on_path::{DEFAULT_PATHEXT, PATHEXT};

fn entries(value: &OsStr, separator: char) -> Vec<OsString> {
    let text = os_text(value);
    text.view().split_where(|point| point == u32::from(separator)).into_iter().filter_map(|entry| os_string_of_text(&entry.to_text())).collect()
}

#[cfg(windows)]
fn names(program: &str, inherited: &BTreeMap<OsString, OsString>) -> Vec<OsString> {
    let extensions = os_variable(inherited, PATHEXT).unwrap_or(OsStr::new(DEFAULT_PATHEXT));
    entries(extensions, HOST_PATH_SEPARATOR)
        .into_iter()
        .filter(|extension| !extension.is_empty())
        .filter_map(|extension| {
            let mut name = OsString::from(program);
            name.push(os_string_of_text(&os_text(&extension).view().lowercase())?);
            Some(name)
        })
        .collect()
}

#[cfg(not(windows))]
fn names(program: &str, _inherited: &BTreeMap<OsString, OsString>) -> Vec<OsString> {
    vec![program.into()]
}

/// Tell whether a program is a git stand-in or cannot be read. Takes the program's path. Returns
/// the answer.
pub fn is_standin(program: &Path) -> bool {
    let Ok(target) = std::fs::canonicalize(program) else { return true };
    let name = target.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
    if STANDIN_PROGRAMS.contains(&name.as_str()) {
        return true;
    }
    if !std::fs::metadata(&target).is_ok_and(|found| found.is_file()) {
        return true;
    }
    let mut head = Vec::new();
    match std::fs::File::open(&target).and_then(|file| file.take(HEAD_BYTES).read_to_end(&mut head)) {
        Ok(_) => head.windows(STANDIN_MARK.len()).any(|window| window == STANDIN_MARK),
        Err(_) => true,
    }
}

/// Find the git saw runs. Takes the inherited environment. Returns the first git on its PATH that
/// is not a git stand-in, or none.
pub fn real_git(inherited: &BTreeMap<OsString, OsString>) -> Option<PathBuf> {
    real_program("git", inherited)
}

/// Find a program saw runs by name, such as `git` or `gh`: the first on the inherited PATH that is
/// not a git stand-in, or none.
pub fn real_program(program: &str, inherited: &BTreeMap<OsString, OsString>) -> Option<PathBuf> {
    let names = names(program, inherited);
    entries(os_variable(inherited, PATH).unwrap_or(OsStr::new(HOST_DEFAULT_PATH)), HOST_PATH_SEPARATOR)
        .into_iter()
        .filter(|folder| !folder.is_empty() && Path::new(folder).is_absolute())
        .flat_map(|folder| names.iter().map(move |name| Path::new(&folder).join(name)))
        .find(|candidate| {
            std::fs::metadata(candidate).is_ok_and(|found| found.is_file()) && is_runnable(candidate) && !is_standin(candidate)
        })
}
