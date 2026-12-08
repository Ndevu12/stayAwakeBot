//! Finds the git saw runs: the first git on PATH that is not a git stand-in.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::system_programs::is_runnable;

pub const STANDIN_MARK: &[u8] = b"saw-govern-standin";
const STANDIN_PROGRAMS: &[&str] = &["saw-git-standin", "saw-git-standin.exe"];
const HEAD_BYTES: u64 = 512;

#[cfg(windows)]
const DEFAULT_PATH: &str = ".;C:\\bin";
#[cfg(not(windows))]
const DEFAULT_PATH: &str = "/bin:/usr/bin";

#[cfg(windows)]
const PATH_SEPARATOR: char = ';';
#[cfg(not(windows))]
const PATH_SEPARATOR: char = ':';

#[cfg(windows)]
fn variable<'a>(inherited: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    inherited.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}

#[cfg(not(windows))]
fn variable<'a>(inherited: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    inherited.get(name).map(String::as_str)
}

#[cfg(windows)]
fn names(inherited: &BTreeMap<String, String>) -> Vec<String> {
    let extensions = variable(inherited, "PATHEXT").unwrap_or(".COM;.EXE;.BAT;.CMD");
    extensions.split(PATH_SEPARATOR).filter(|extension| !extension.is_empty()).map(|extension| format!("git{}", extension.to_lowercase())).collect()
}

#[cfg(not(windows))]
fn names(_inherited: &BTreeMap<String, String>) -> Vec<String> {
    vec!["git".into()]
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
pub fn real_git(inherited: &BTreeMap<String, String>) -> Option<PathBuf> {
    let names = names(inherited);
    variable(inherited, "PATH")
        .unwrap_or(DEFAULT_PATH)
        .split(PATH_SEPARATOR)
        .filter(|folder| !folder.is_empty() && Path::new(folder).is_absolute())
        .flat_map(|folder| names.iter().map(move |name| Path::new(folder).join(name)))
        .find(|candidate| {
            std::fs::metadata(candidate).is_ok_and(|found| found.is_file()) && is_runnable(candidate) && !is_standin(candidate)
        })
}
