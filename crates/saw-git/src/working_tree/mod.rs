//! Compares a working tree with its commit: the index's entries, the files on disk and submodules.

pub mod changes_in_the_way;
pub mod checkout_refs;
pub mod checkouts;
pub mod ignored_file;
pub(crate) mod checkout_copy;
pub(crate) mod conversion;
pub(crate) mod filters_off;
pub mod index_lock;
pub mod left_out;
pub mod listed_entries;
pub(crate) mod listings;
pub(crate) mod operator_files;
pub mod prepared_move;
pub mod saved_branch;
pub(crate) mod recorded;
pub mod stored_files;
pub mod uncommitted;
pub mod write_files;
pub mod written_since;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::calls::{DIFF_NAMES_BETWEEN, LS_FILES_STAGE, REV_PARSE_REVISION, STATUS_OF_TRACKED_FILES};
use crate::repository_queries::RepositoryQueries;
use crate::{Git, Request};
use filters_off::filters_off;
use listings::{Listing, entries};
use saw_platform::files::path_of_bytes;
use saw_platform::programs::Finished;

const SUBMODULE: &[u8] = b"160000";

/// Answer whether a working tree holds every tracked file as HEAD's commit records it, with no submodule
/// checked out, None when git could not say. git compares the files itself, with every filter off.
pub fn holds_its_commit(git: &Git, root: &Path, commit: &str) -> Option<bool> {
    let filters_switched_off = filters_off(git, root)?;
    let mut request = Request::new(Some(root), STATUS_OF_TRACKED_FILES.call());
    request.saw_settings = Some(&filters_switched_off);
    let told = git.run(&request).ok().filter(Finished::succeeded)?.stdout;
    let (about_head, changes): (Vec<&[u8]>, Vec<&[u8]>) = told.split(|byte| *byte == 0).filter(|record| !record.is_empty()).partition(|record| record.starts_with(b"# "));
    if !about_head.contains(&format!("# branch.oid {commit}").as_bytes()) || !changes.into_iter().all(only_adds_a_path) {
        return Some(false);
    }
    let indexed = entries(&RepositoryQueries::new(git, None, root).output(LS_FILES_STAGE.call(), Vec::new(), Vec::new())?, Listing::Index)?;
    for path in indexed.iter().filter(|(_, (mode, _, _))| mode.as_slice() == SUBMODULE).map(|(path, _)| path) {
        if fs::symlink_metadata(root.join(path_of_bytes(path)?).join(".git")).is_ok() {
            return Some(false);
        }
    }
    Some(true)
}

/// Tell whether a change git status lists is a path the commit does not have: its mode there is zero.
fn only_adds_a_path(change: &[u8]) -> bool {
    change.starts_with(b"1 ") && change.split(|byte| *byte == b' ').nth(3) == Some(b"000000")
}

/// Read the commit HEAD names, None when git could not say or HEAD names none.
pub fn head_commit(queries: &RepositoryQueries<'_>) -> Option<String> {
    commit_at(queries, "HEAD")
}

/// Read the commit a name such as `ORIG_HEAD` points at, None when git could not say or it names none.
pub fn commit_at(queries: &RepositoryQueries<'_>, name: &str) -> Option<String> {
    let named = queries.text(REV_PARSE_REVISION.with(&[name]));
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
