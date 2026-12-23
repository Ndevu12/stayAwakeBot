//! The files a sparse checkout leaves out of a folder.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use saw_platform::files::path_of_bytes;

use super::listings::{Listing, entries, recorded_stats};
use crate::Git;
use crate::calls::{LS_FILES_STAGE, LS_FILES_STAGE_DEBUG};
use crate::repository_queries::RepositoryQueries;

/// The bit git's index sets for a file it leaves out of the folder.
const SKIP_WORKTREE: u32 = 0x4000_0000;
/// The bit git's index sets for a file it was only told of, with no content yet.
const INTENT_TO_ADD: u32 = 0x2000_0000;

/// The files left out of a folder, each with the mode and object git's index holds for it.
pub type LeftOut = BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>;

/// List the tracked files git left out of a folder, None when git could not say.
pub fn left_out(git: &Git, worktree: &Path) -> Option<LeftOut> {
    let queries = RepositoryQueries::new(git, None, worktree);
    let recorded = recorded_stats(&queries.output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    if !recorded.values().any(is_marked) {
        return Some(LeftOut::new());
    }
    let indexed = entries(&queries.output(LS_FILES_STAGE.call(), Vec::new(), Vec::new())?, Listing::Index)?;
    let found = indexed.into_iter().filter(|(path, (_, _, stage))| stage == b"0" && recorded.get(path).is_some_and(|fields| is_left_out(worktree, path, fields)));
    Some(found.map(|(path, (mode, object, _))| (path, (mode, object))).collect())
}

/// List the tracked files git's index marks as left out, on disk or not, None when git could not say.
pub fn marked_as_left_out(git: &Git, worktree: &Path) -> Option<BTreeSet<Vec<u8>>> {
    let recorded = recorded_stats(&RepositoryQueries::new(git, None, worktree).output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    Some(recorded.into_iter().filter(|(_, fields)| is_marked(fields)).map(|(path, _)| path).collect())
}

/// Tell whether git left a file out of a folder, from the fields its index records for the file.
pub(super) fn is_left_out(worktree: &Path, path: &[u8], recorded: &BTreeMap<String, String>) -> bool {
    is_marked(recorded) && nothing_at(worktree, path)
}

/// Tell whether git's index marks a file as left out.
fn is_marked(recorded: &BTreeMap<String, String>) -> bool {
    recorded.get("flags").and_then(|flags| u32::from_str_radix(flags, 16).ok()).is_some_and(|flags| flags & (SKIP_WORKTREE | INTENT_TO_ADD) == SKIP_WORKTREE)
}

/// Tell whether a folder has nothing at a path, and only folders on the way to it.
pub(super) fn nothing_at(worktree: &Path, path: &[u8]) -> bool {
    let Some(relative) = path_of_bytes(path) else { return false };
    let missing = |at: &Path| fs::symlink_metadata(at).is_err_and(|error| error.kind() == ErrorKind::NotFound);
    let on_the_way = relative.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).map(|folder| worktree.join(folder));
    missing(&worktree.join(&relative)) && on_the_way.into_iter().all(|folder| missing(&folder) || fs::symlink_metadata(&folder).is_ok_and(|found| found.is_dir()))
}
