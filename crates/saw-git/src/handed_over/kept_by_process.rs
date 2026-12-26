//! Keeps the programs a stand-in handed a command over to in a file named for its process, for a script that empties its environment.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::is_safe_write_target;
use saw_platform::os_text::{os_string_of_text, os_text};
use saw_platform::processes::started;
use saw_platform::programs::process_id;
use saw_platform::sandbox::write::{AtALink, Mode, make_folder, read_back, remove_file, replace};
use saw_utils::encodings::surrogate_escape::{decoded, encoded};

/// The folder of every program's state below the home folder, which such a script keeps.
const STATE: &str = ".local/state";

/// The folder of the files, below that one.
const FOLDER: &str = "saw/govern/handed-over";

/// The most processes looked at above this one.
const PROCESSES_ABOVE: usize = 8;

/// The most bytes one file holds.
const LARGEST: u64 = 1 << 20;

/// Name the folder of the files, none on Windows, without a home folder and where a link leads elsewhere.
fn folder(inherited: &BTreeMap<OsString, OsString>) -> Option<PathBuf> {
    if cfg!(windows) {
        return None;
    }
    let state = Some(Environment::from_os_variables(inherited.clone()).home()).filter(|home| home.is_absolute())?.join(STATE);
    let folder = state.join(FOLDER);
    is_safe_write_target(&folder, &state).then_some(folder)
}

/// Name the file of a process by its id and start, None for one that ended.
fn file_name(pid: u32) -> Option<(String, u32)> {
    started(pid).map(|start| (format!("{pid}-{}", start.at_ns), start.ppid))
}

/// Keep the list for this process and the ones it starts, and remove the files of ended processes. Without a home folder nothing is kept.
pub fn keep(inherited: &BTreeMap<OsString, OsString>, list: &OsStr) {
    let Some(folder) = folder(inherited) else { return };
    let (Some((name, _)), Some(text)) = (file_name(process_id()), encoded(&os_text(list))) else { return };
    if make_folder(&folder, Some(0o700)).is_ok() {
        remove_ended(&folder);
        let _ = replace(&folder.join(name), &text, Mode::Set(0o600), AtALink::Refuse);
    }
}

/// List the files kept in a folder, each with its process.
fn files_in(folder: &Path) -> impl Iterator<Item = (PathBuf, String, u32)> {
    fs::read_dir(folder).into_iter().flatten().flatten().filter_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        let (pid, start) = name.split_once('-')?;
        start.parse::<i128>().ok()?;
        let pid = pid.parse().ok()?;
        Some((entry.path(), name, pid))
    })
}

fn remove_ended(folder: &Path) {
    for (file, name, pid) in files_in(folder) {
        if file_name(pid).is_none_or(|(running, _)| running != name) {
            let _ = remove_file(&file);
        }
    }
}

/// Remove every file kept, and their folder.
pub fn remove_every(inherited: &BTreeMap<OsString, OsString>) {
    let Some(folder) = folder(inherited) else { return };
    for (file, ..) in files_in(&folder) {
        let _ = remove_file(&file);
    }
    let _ = fs::remove_dir(&folder);
}

/// Read the list kept for this process, else for the nearest one above it that has one.
pub fn kept(inherited: &BTreeMap<OsString, OsString>) -> Option<OsString> {
    let folder = folder(inherited).filter(|folder| folder.is_dir())?;
    let mut pid = process_id();
    for _ in 0..=PROCESSES_ABOVE {
        let (name, above) = file_name(pid)?;
        if let Some(text) = read_back(&folder.join(name), LARGEST, AtALink::Refuse) {
            return os_string_of_text(&decoded(&text));
        }
        pid = above;
    }
    None
}
