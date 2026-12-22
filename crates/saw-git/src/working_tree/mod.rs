//! Compares a working tree with its commit: the index's entries, the files on disk and submodules.

pub mod changes_in_the_way;
pub mod checkout_refs;
pub(crate) mod checkout_copy;
pub(crate) mod conversion;
pub(crate) mod filters_off;
pub use conversion::passes_through_a_link;
pub mod index_lock;
pub mod listed_entries;
pub(crate) mod listings;
pub(crate) mod operator_files;
pub mod prepared_move;
pub mod saved_branch;
pub(crate) mod recorded;
pub mod stored_files;
pub mod uncommitted;
pub mod write_files;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::calls::{CONFIG_FILE_MODE, DIFF_NAMES_BETWEEN, LS_FILES_STAGE, LS_FILES_STAGE_DEBUG, LS_TREE_ALL, REV_PARSE_GIT_PATH, REV_PARSE_REVISION};
use crate::repository_queries::RepositoryQueries;
use listings::{Listing, entries, recorded_stats};
use recorded::{OnDisk, unchanged_since_recorded};

const SUBMODULE: &[u8] = b"160000";

/// Answer whether a working tree matches a commit in the index and on disk, with no submodule
/// checked out, None when git could not say.
pub fn holds_its_commit(queries: &RepositoryQueries<'_>, root: &Path, commit: &str) -> Option<bool> {
    let committed = entries(&queries.output(LS_TREE_ALL.with(&[commit]), Vec::new(), Vec::new())?, Listing::Tree)?;
    let indexed = entries(&queries.output(LS_FILES_STAGE.call(), Vec::new(), Vec::new())?, Listing::Index)?;
    let stats = recorded_stats(&queries.output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    let index_file = queries.output(REV_PARSE_GIT_PATH.with(&["index"]), Vec::new(), Vec::new())?;
    let index_written = modified_nanoseconds(&root.join(String::from_utf8(index_file).ok()?.trim_end_matches('\n')))?;
    let on_disk = OnDisk { executable_bit_counts: queries.text(CONFIG_FILE_MODE.call()).trim() != "false", index_written };
    for (path, (mode, id, _)) in &committed {
        let Some((index_mode, index_id, stage)) = indexed.get(path) else { return Some(false) };
        if stage.as_slice() != b"0" || index_mode != mode || index_id != id {
            return Some(false);
        }
        let file = root.join(saw_platform::files::path_of_bytes(path)?);
        if mode.as_slice() == SUBMODULE {
            if fs::symlink_metadata(file.join(".git")).is_ok() {
                return Some(false);
            }
            continue;
        }
        if !stats.get(path).is_some_and(|recorded| unchanged_since_recorded(&file, recorded, mode, &on_disk)) {
            return Some(false);
        }
    }
    Some(true)
}

/// Read the commit HEAD names, None when git could not say or HEAD names none.
pub fn head_commit(queries: &RepositoryQueries<'_>) -> Option<String> {
    let named = queries.text(REV_PARSE_REVISION.with(&["HEAD"]));
    let commit = named.trim();
    (matches!(commit.len(), 40 | 64) && commit.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| commit.to_string())
}

/// List every path that differs between two commits, deletions included, None when git could not.
pub fn paths_between(queries: &RepositoryQueries<'_>, base: &str, commit: &str) -> Option<BTreeSet<Vec<u8>>> {
    let listed = queries.output(DIFF_NAMES_BETWEEN.with(&[base, commit]), Vec::new(), Vec::new())?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(<[u8]>::to_vec).collect())
}

pub(crate) fn modified_nanoseconds(path: &Path) -> Option<i128> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let since = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(i128::try_from(since.as_nanos()).ok()?)
}
