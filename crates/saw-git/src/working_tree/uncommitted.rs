//! Lists the paths a checkout holds differently from its HEAD: staged changes, conflicts, files whose
//! converted bytes differ from the index, changed submodules, and untracked files git does not ignore.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::conversion::{Borrowed, NO_FILTER, content_matches, conversion_settings, converted_as_in};
use super::left_out::is_left_out;
use super::listings::{Listing, entries, recorded_stats};
use super::operator_files::{global_excludes_file, global_settings};
use super::recorded::{OnDisk, unchanged_since_recorded};
use super::{head_commit, modified_nanoseconds};
use crate::calls::{CONFIG_EXCLUDES_FILE, CONFIG_FILE_MODE, LS_FILES_STAGE, LS_FILES_STAGE_DEBUG, LS_FILES_UNTRACKED, LS_TREE_ALL, REV_PARSE_GIT_PATH};
use crate::repository_queries::RepositoryQueries;
use crate::saw_settings::SawSettings;
use crate::{Call, Git, Request};
use saw_platform::files::path_of_bytes;

const SUBMODULE: &[u8] = b"160000";
const SIZE_BITS: u64 = 0xFFFF_FFFF;
const SUBMODULE_DEPTH: usize = 8;

/// List every path a working tree holds differently from its HEAD, sorted, None when git could
/// not say. `place` is a folder saw may make a repository in to compare files the way git converts them.
pub fn uncommitted_paths(git: &Git, worktree: &Path, place: &Path) -> Option<Vec<Vec<u8>>> {
    paths_at_depth(git, worktree, place, 0)
}

/// Tell whether a working tree holds anything its HEAD does not: yes when it cannot be read.
fn is_dirty(git: &Git, worktree: &Path, place: &Path, depth: usize) -> bool {
    paths_at_depth(git, worktree, place, depth).is_none_or(|found| !found.is_empty())
}

fn paths_at_depth(git: &Git, worktree: &Path, place: &Path, depth: usize) -> Option<Vec<Vec<u8>>> {
    let queries = RepositoryQueries::new(git, None, worktree);
    let ask = |call: Call| git.run(&Request::new(Some(worktree), call)).ok().filter(|done| done.succeeded()).map(|done| done.stdout);
    let text = |call: Call| String::from_utf8_lossy(&ask(call).unwrap_or_default()).trim().to_string();
    let committed = match head_commit(&queries) {
        Some(head) => entries(&ask(LS_TREE_ALL.with(&[&head]))?, Listing::Tree)?,
        None => BTreeMap::new(),
    };
    let indexed = entries(&ask(LS_FILES_STAGE.call())?, Listing::Index)?;
    let mut changed: BTreeSet<Vec<u8>> = committed.keys().chain(indexed.keys()).filter(|path| match indexed.get(*path) {
        None => true,
        Some((mode, id, stage)) => stage.as_slice() != b"0" || committed.get(*path).map(|entry| (&entry.0, &entry.1)) != Some((mode, id)),
    }).cloned().collect();
    let tracked: Vec<(&Vec<u8>, &Vec<u8>, &Vec<u8>)> = indexed.iter().filter(|(_, (_, _, stage))| stage.as_slice() == b"0").map(|(path, (mode, id, _))| (path, mode, id)).collect();
    for (path, mode, id) in &tracked {
        if mode.as_slice() == SUBMODULE && submodule_dirty(git, &worktree.join(path_of_bytes(path)?), id, place, depth) {
            changed.insert((*path).clone());
        }
    }
    let stats = recorded_stats(&ask(LS_FILES_STAGE_DEBUG.call())?);
    let index_file = String::from_utf8(ask(REV_PARSE_GIT_PATH.with(&["index"]))?).ok()?;
    let on_disk = OnDisk { executable_bit_counts: text(CONFIG_FILE_MODE.call()) != "false", index_written: modified_nanoseconds(&worktree.join(index_file.trim_end_matches('\n'))).unwrap_or(i128::MIN) };
    let no_stats = BTreeMap::new();
    let mut compare = Vec::new();
    for (path, mode, id) in tracked.into_iter().filter(|(_, mode, _)| mode.as_slice() != SUBMODULE) {
        let file = worktree.join(path_of_bytes(path)?);
        let recorded = stats.get(path).unwrap_or(&no_stats);
        if is_left_out(worktree, path, recorded) || unchanged_since_recorded(&file, recorded, mode, &on_disk) {
            continue;
        }
        let recorded_size = recorded.get("size").map_or("0", String::as_str);
        let resized = recorded_size != "0" && fs::symlink_metadata(&file).ok().zip(recorded_size.parse::<u64>().ok()).is_none_or(|(found, size)| found.len() & SIZE_BITS != size);
        if resized {
            changed.insert(path.clone());
        } else {
            compare.push((path, mode, id));
        }
    }
    if !compare.is_empty() {
        let settings = conversion_settings(git, worktree);
        let borrowed = Borrowed::over(git, worktree, &place.join(depth.to_string()))?;
        let paths: Vec<&Vec<u8>> = compare.iter().map(|(path, _, _)| *path).collect();
        if !converted_as_in(git, worktree, &borrowed, &paths, &settings) {
            changed.extend(paths.into_iter().cloned());
        } else {
            let unfiltered = borrowed.attributes_then(NO_FILTER);
            for (path, mode, id) in compare {
                if !unfiltered || !content_matches(&borrowed, worktree, (path, mode, id), on_disk.executable_bit_counts, &settings) {
                    changed.insert(path.clone());
                }
            }
        }
    }
    changed.extend(untracked(git, worktree)?);
    Some(changed.into_iter().collect())
}

/// Tell whether the submodule checked out at a folder holds anything its recorded commit does not
/// hold: no for one never initialised, yes past the nesting depth.
fn submodule_dirty(git: &Git, folder: &Path, id: &[u8], place: &Path, depth: usize) -> bool {
    if fs::symlink_metadata(folder.join(".git")).is_err() {
        return false;
    }
    if depth >= SUBMODULE_DEPTH {
        return true;
    }
    let head = head_commit(&RepositoryQueries::new(git, None, folder)).unwrap_or_default();
    head.as_bytes() != id || is_dirty(git, folder, place, depth + 1)
}

/// List the untracked files git does not ignore, with the operator's global ignore file when the
/// repository's settings name none.
fn untracked(git: &Git, worktree: &Path) -> Option<Vec<Vec<u8>>> {
    let own = git.run(&Request::new(Some(worktree), CONFIG_EXCLUDES_FILE.call())).ok().filter(|done| done.succeeded()).map(|done| String::from_utf8_lossy(&done.stdout).trim().to_string()).unwrap_or_default();
    let excludes = if own.is_empty() { global_excludes_file(git, &global_settings(git, worktree)) } else { None };
    let settings = excludes.map(|file| SawSettings::new(vec![("core.excludesFile".into(), file.to_string_lossy().into_owned())]));
    let mut request = Request::new(Some(worktree), LS_FILES_UNTRACKED.call());
    request.saw_settings = settings.as_ref();
    let listed = git.run(&request).ok().filter(|done| done.succeeded())?.stdout;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(<[u8]>::to_vec).collect())
}
