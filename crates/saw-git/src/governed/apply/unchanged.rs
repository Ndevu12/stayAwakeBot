//! Compares the operator's folder with the recorded check: its HEAD, each file the update writes,
//! each index entry it sets, and the digest each written file holds.

use std::fs;
use std::path::{Path, PathBuf};

use super::{CHANGED_SINCE, Written};
use crate::attributes::regular_file;
use crate::calls::LS_FILES_STAGE;
use crate::governed::listings::{IndexEntries, index_entries};
use crate::governed::written::{hex_sha256, native};
use crate::governed::{output_of, small_utf8_text};
use crate::{Git, Request};

pub const ABSENT: &str = "absent";
pub const FOLDER: &str = "folder";
const INDEX_NOT_READ: &str = "the folder was not changed: its index could not be read";

/// Describe what a path holds now: absent, a folder, or the digest of a file or a link's target,
/// empty when it cannot be read.
pub fn state_of(path: &Path) -> String {
    let Ok(found) = fs::symlink_metadata(path) else { return ABSENT.into() };
    if found.is_dir() {
        return FOLDER.into();
    }
    if found.file_type().is_symlink() {
        return fs::read_link(path).map(|target| hex_sha256(target.as_os_str().as_encoded_bytes())).unwrap_or_default();
    }
    if !found.is_file() {
        return String::new();
    }
    regular_file(path, found.len()).map(|data| hex_sha256(&data)).unwrap_or_default()
}

/// Name a file of the folder by its listed path, None for a name the system cannot hold.
pub(super) fn in_the_folder(top: &Path, rel: &[u8]) -> Option<PathBuf> {
    native(rel).map(|name| top.join(name))
}

/// Describe what a listed path of the folder holds now, None for a name the system cannot hold.
fn state_in_the_folder(top: &Path, rel: &[u8]) -> Option<String> {
    in_the_folder(top, rel).map(|path| state_of(&path))
}

/// Say why the folder no longer matches the recorded check, None for a folder that does.
pub(super) fn changed_since_the_check(git: &Git, result: &Written) -> Option<&'static str> {
    if small_utf8_text(&result.git_dir.join("HEAD")).is_none_or(|now| now.trim() != result.head_before.trim()) {
        return Some(CHANGED_SINCE);
    }
    if result.files.iter().any(|(rel, _, _)| state_in_the_folder(&result.top, rel).as_ref() != result.before.get(rel)) {
        return Some(CHANGED_SINCE);
    }
    let Some(current) = folder_index(git, &result.top) else { return Some(INDEX_NOT_READ) };
    let differs = result.index.iter().any(|(rel, before, _)| current.get(rel).map(Vec::as_slice).unwrap_or_default() != before.as_slice());
    differs.then_some(CHANGED_SINCE)
}

fn folder_index(git: &Git, top: &Path) -> Option<IndexEntries> {
    index_entries(&output_of(git, &Request::new(Some(top), LS_FILES_STAGE.call()))?)
}

/// Tell whether each written file holds the digest it was judged with, and each removed one is gone.
pub(super) fn holds_the_digests(result: &Written) -> bool {
    result.files.iter().all(|(rel, mode, _)| {
        let Some(now) = state_in_the_folder(&result.top, rel) else { return false };
        if mode.is_empty() { now == ABSENT || now == FOLDER } else { Some(&now) == result.digests.get(rel) }
    })
}
