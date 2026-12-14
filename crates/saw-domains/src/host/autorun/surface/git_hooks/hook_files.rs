//! Finds the files of a hooks folder: the hooks git runs from it and the support files beside them.

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::contexts::HOOK_NAMES;
use saw_git::hook_scripts::EVENTS;
use saw_platform::files::{may_execute, path_state, PathState};

use crate::host::autorun::entry::path_key;

/// The most support files one hooks folder may hold before the whole folder counts as unread.
pub const MAX_SUPPORT_FILES: usize = 4096;

/// Write a path the way main lists a place it could not read. Takes the path. Returns the text.
pub fn unread_text(path: &Path) -> String {
    path_key(path).with_surrogates_replaced()
}

/// Tell whether git, or a hook saw installed, runs a file of this name. Takes the name. Returns the
/// answer.
pub fn runs_as_hook(name: &str) -> bool {
    HOOK_NAMES.contains(&name) || name.strip_suffix(".local").is_some_and(|event| EVENTS.contains(&event))
}

/// List a folder's children sorted by name. Takes the folder. Returns them, or the error.
fn sorted_children(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut children: Vec<PathBuf> = fs::read_dir(folder)?.map(|entry| entry.map(|found| found.path())).collect::<Result<_, _>>()?;
    children.sort();
    Ok(children)
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|found| found.is_file())
}

/// List the hooks git runs from a folder: readable regular files this account may execute, with a
/// hook's name. Takes the folder and the list of places that could not be read. Returns the hooks,
/// sorted.
pub fn executable_hook_files(folder: &Path, unread: &mut Vec<String>) -> Vec<PathBuf> {
    match path_state(folder) {
        PathState::Absent => return Vec::new(),
        PathState::Unverified => {
            unread.push(unread_text(folder));
            return Vec::new();
        }
        PathState::Readable => {}
    }
    let Ok(children) = sorted_children(folder) else {
        unread.push(unread_text(folder));
        return Vec::new();
    };
    let mut hooks = Vec::new();
    for child in children {
        match path_state(&child) {
            PathState::Unverified => unread.push(unread_text(&child)),
            PathState::Readable if is_regular_file(&child) && may_execute(&child) && runs_as_hook(&file_name(&child)) => hooks.push(child),
            _ => {}
        }
    }
    hooks
}

/// Tell whether a file is a hook git runs from a folder: at its root, with a hook's name,
/// and executable. Takes the folder and the file. Returns the answer.
pub fn is_hook_of(folder: &Path, path: &Path) -> bool {
    path.parent() == Some(folder) && runs_as_hook(&file_name(path)) && may_execute(path)
}

/// List every file under a hooks folder that is not a hook git runs, shallowest first, stopping one
/// past the most a folder may hold. Takes the folder and the list of places that could not be read,
/// to which each folder that would not list is added. Returns the files.
pub fn support_files(folder: &Path, unread: &mut Vec<String>) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = std::collections::VecDeque::from([folder.to_path_buf()]);
    while found.len() <= MAX_SUPPORT_FILES {
        let Some(current) = pending.pop_front() else { break };
        let Ok(children) = sorted_children(&current) else {
            unread.push(unread_text(&current));
            continue;
        };
        for child in children {
            if fs::metadata(&child).is_ok_and(|meta| meta.is_dir()) {
                pending.push_back(child);
            } else if is_regular_file(&child) && !is_hook_of(folder, &child) {
                found.push(child);
            }
        }
    }
    found
}
