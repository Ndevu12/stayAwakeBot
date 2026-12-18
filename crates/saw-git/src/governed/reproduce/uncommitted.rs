//! Lists the paths a checkout holds differently from its HEAD: staged changes, conflicts, tracked
//! files whose bytes differ from the index, and untracked files git does not ignore.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::super::{output_of, text_of};
use crate::calls::{
    CONFIG_EXCLUDES_FILE, CONFIG_FILE_MODE, CONFIG_GLOBAL_INCLUDED_LIST, LS_FILES_STAGE, LS_FILES_STAGE_DEBUG, LS_FILES_UNTRACKED, LS_TREE_ALL,
    REV_PARSE_GIT_PATH,
};
use crate::repository_queries::RepositoryQueries;
use crate::saw_settings::SawSettings;
use crate::working_tree::listings::{Listing, entries, native_path, recorded_stats};
use crate::working_tree::recorded::{OnDisk, unchanged_since_recorded};
use crate::working_tree::{head_commit, modified_nanoseconds};
use crate::{Git, Request};

const SUBMODULE: &[u8] = b"160000";
const SIZE_BITS: u64 = 0xFFFF_FFFF;

/// List every path a working tree holds differently from its HEAD, sorted, None when git could not say.
pub(super) fn uncommitted_paths(git: &Git, worktree: &Path) -> Option<Vec<Vec<u8>>> {
    let queries = RepositoryQueries::new(git, None, worktree);
    let ask = |call| output_of(git, &Request::new(Some(worktree), call));
    let committed = match head_commit(&queries) {
        Some(head) => entries(&ask(LS_TREE_ALL.with(&[&head]))?, Listing::Tree)?,
        None => BTreeMap::new(),
    };
    let indexed = entries(&ask(LS_FILES_STAGE.call())?, Listing::Index)?;
    let mut changed: BTreeSet<Vec<u8>> = committed.keys().chain(indexed.keys()).filter(|path| match indexed.get(*path) {
        None => true,
        Some((mode, id, stage)) => stage.as_slice() != b"0" || committed.get(*path).map(|entry| (&entry.0, &entry.1)) != Some((mode, id)),
    }).cloned().collect();
    let stats = recorded_stats(&ask(LS_FILES_STAGE_DEBUG.call())?);
    let index_file = String::from_utf8(ask(REV_PARSE_GIT_PATH.with(&["index"]))?).ok()?;
    let on_disk = OnDisk {
        executable_bit_counts: text_of(git, &Request::new(Some(worktree), CONFIG_FILE_MODE.call())) != "false",
        index_written: modified_nanoseconds(&worktree.join(index_file.trim_end_matches('\n'))).unwrap_or(i128::MIN),
    };
    let no_stats = BTreeMap::new();
    let mut compare = Vec::new();
    for (path, (mode, id, stage)) in &indexed {
        if stage.as_slice() != b"0" || mode.as_slice() == SUBMODULE {
            continue;
        }
        let file = worktree.join(native_path(path)?);
        let recorded = stats.get(path).unwrap_or(&no_stats);
        if unchanged_since_recorded(&file, recorded, mode, &on_disk) {
            continue;
        }
        let recorded_size = recorded.get("size").map_or("0", String::as_str);
        let resized = recorded_size != "0" && fs::symlink_metadata(&file).ok().zip(recorded_size.parse::<u64>().ok()).is_none_or(|(found, size)| found.len() & SIZE_BITS != size);
        if resized {
            changed.insert(path.clone());
        } else {
            compare.push((path, file, id));
        }
    }
    for (path, file, id) in compare {
        if !holds_the_blob(&queries, &file, id) {
            changed.insert(path.clone());
        }
    }
    changed.extend(untracked(git, worktree)?);
    Some(changed.into_iter().collect())
}

/// Tell whether a file's bytes, or a link's target, are the blob the index records.
fn holds_the_blob(queries: &RepositoryQueries<'_>, file: &Path, id: &[u8]) -> bool {
    let Ok(found) = fs::symlink_metadata(file) else { return false };
    let bytes = if found.file_type().is_symlink() {
        fs::read_link(file).map(|named| named.as_os_str().as_encoded_bytes().to_vec())
    } else {
        fs::read(file)
    };
    let Ok(bytes) = bytes else { return false };
    queries.blob_ids(&[&bytes]).is_some_and(|ids| ids.first().is_some_and(|found| found.as_bytes() == id))
}

/// List the untracked files git does not ignore, with the operator's global ignore file when the
/// repository's settings name none.
fn untracked(git: &Git, worktree: &Path) -> Option<Vec<Vec<u8>>> {
    let own = text_of(git, &Request::new(Some(worktree), CONFIG_EXCLUDES_FILE.call()));
    let excludes = if own.is_empty() { global_excludes_file(git, worktree) } else { None };
    let settings = excludes.map(|file| SawSettings::new(vec![("core.excludesFile".into(), file.to_string_lossy().into_owned())]));
    let mut request = Request::new(Some(worktree), LS_FILES_UNTRACKED.call());
    request.saw_settings = settings.as_ref();
    let listed = output_of(git, &request)?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(<[u8]>::to_vec).collect())
}

/// Find the operator's global ignore file when it exists: the one its global settings name, else
/// git's own place for it.
fn global_excludes_file(git: &Git, worktree: &Path) -> Option<PathBuf> {
    let listed = output_of(git, &Request::new(Some(worktree), CONFIG_GLOBAL_INCLUDED_LIST.call())).unwrap_or_default();
    let mut named = String::new();
    for entry in String::from_utf8_lossy(&listed).split('\0') {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
        if key == "core.excludesfile" {
            named = value.to_string();
        }
    }
    let variable = |name: &str| git.inherited.get(std::ffi::OsStr::new(name)).filter(|value| !value.is_empty()).map(PathBuf::from);
    let home = variable(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    let candidate = if !named.is_empty() {
        match named.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => home?.join(rest.trim_start_matches(['/', '\\'])),
            _ => PathBuf::from(&named),
        }
    } else {
        variable("XDG_CONFIG_HOME").or_else(|| home.map(|home| home.join(".config")))?.join("git").join("ignore")
    };
    candidate.is_file().then_some(candidate)
}
