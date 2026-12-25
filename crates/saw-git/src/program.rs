//! Finds the git or gh saw runs: the first on PATH that is not a git stand-in.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use saw_platform::os_text::{os_string_of_text, os_text};
use saw_platform::search_paths::{os_variable, search_folders, HOST_DEFAULT_PATH, PATH};
use saw_platform::system_programs::is_runnable;

use crate::handed_over::runs_below;

pub const STANDIN_MARK: &[u8] = b"saw-govern-standin";
const STANDIN_PROGRAMS: &[&str] = &["saw-git-standin", "saw-git-standin.exe"];
const HEAD_BYTES: u64 = 512;
/// The variable that names the git a stand-in runs. Every stand-in's program holds this name.
pub const REAL_GIT_SETTING: &str = "SAW_REAL_GIT";
/// How a program of this system starts, a Mach-O one in either byte order or for several processors.
const PROGRAM_STARTS: [&[u8]; 5] = [b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"];

#[cfg(windows)]
use saw_platform::{programs::on_path::{DEFAULT_PATHEXT, PATHEXT}, search_paths::HOST_PATH_SEPARATOR};

/// Tell whether bytes hold a mark, jumping from one of its first byte to the next.
fn holds(bytes: &[u8], mark: &[u8]) -> bool {
    let mut rest = bytes;
    while rest.skip_until(mark[0]).is_ok_and(|passed| passed > 0) {
        if rest.starts_with(&mark[1..]) {
            return true;
        }
    }
    false
}

/// Split a list such as PATH into its entries.
pub(crate) fn entries(value: &OsStr, separator: char) -> Vec<OsString> {
    let text = os_text(value);
    text.view().split_where(|point| point == u32::from(separator)).into_iter().filter_map(|entry| os_string_of_text(&entry.to_text())).collect()
}

/// List the file names a program can have on this system.
#[cfg(windows)]
pub(crate) fn names(program: &str, inherited: &BTreeMap<OsString, OsString>) -> Vec<OsString> {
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

/// List the file names a program can have on this system.
#[cfg(not(windows))]
pub(crate) fn names(program: &str, _inherited: &BTreeMap<OsString, OsString>) -> Vec<OsString> {
    vec![program.into()]
}

/// Tell whether a program is a git stand-in, under any name and copied or linked, or cannot be read.
pub fn is_standin(program: &Path) -> bool {
    let Ok(target) = std::fs::canonicalize(program) else { return true };
    let name = target.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
    if STANDIN_PROGRAMS.contains(&name.as_str()) {
        return true;
    }
    if !std::fs::metadata(&target).is_ok_and(|found| found.is_file()) {
        return true;
    }
    match head(&target) {
        Ok(head) if is_a_built_program(&head) => std::fs::read(&target).map_or(true, |program| holds(&program, REAL_GIT_SETTING.as_bytes())),
        Ok(head) => holds(&head, STANDIN_MARK),
        Err(_) => true,
    }
}

fn head(program: &Path) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    std::fs::File::open(program)?.take(HEAD_BYTES).read_to_end(&mut head)?;
    Ok(head)
}

fn is_a_built_program(head: &[u8]) -> bool {
    PROGRAM_STARTS.iter().any(|start| head.starts_with(start))
}

/// Tell whether a file is a script another program reads.
pub(crate) fn is_a_script(program: &Path) -> bool {
    head(program).is_ok_and(|head| !is_a_built_program(&head))
}

/// Find the git saw runs. Takes the inherited environment. Returns the first git on its PATH that
/// is not a git stand-in, or none.
pub fn real_git(inherited: &BTreeMap<OsString, OsString>) -> Option<PathBuf> {
    real_program("git", inherited)
}

/// Find a program saw runs by name, such as `git` or `gh`: the first on the inherited PATH that is
/// neither a git stand-in nor a script this process runs below, or none.
pub fn real_program(program: &str, inherited: &BTreeMap<OsString, OsString>) -> Option<PathBuf> {
    let names = names(program, inherited);
    search_folders(os_variable(inherited, PATH).unwrap_or(OsStr::new(HOST_DEFAULT_PATH)), cfg!(windows))
        .into_iter()
        .flat_map(|folder| names.iter().map(move |name| folder.join(name)))
        .find(|candidate| {
            std::fs::metadata(candidate).is_ok_and(|found| found.is_file())
                && is_runnable(candidate)
                && !is_standin(candidate)
                && !runs_below(candidate, inherited)
        })
}
