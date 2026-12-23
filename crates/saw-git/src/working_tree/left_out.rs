//! The files a sparse checkout leaves out of a folder.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use saw_platform::files::path_of_bytes;

use super::head_commit;
use super::listings::{Listing, entries, recorded_stats};
use crate::calls::{LS_FILES_STAGE, LS_FILES_STAGE_DEBUG, LS_TREE_ALL};
use crate::repository_queries::RepositoryQueries;
use crate::Git;

/// The bit git's index sets for a file it leaves out of the folder.
const SKIP_WORKTREE: u32 = 0x4000_0000;
/// The bit git's index sets for a file it was only told of, with no content yet.
const INTENT_TO_ADD: u32 = 0x2000_0000;

/// The tracked files git left out of a folder: those the index holds as HEAD does, and the mode and object of those with a staged change.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    pub as_committed: BTreeSet<Vec<u8>>,
    pub staged: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
}

/// List the tracked files git left out of a folder, None when git could not say.
pub fn left_out(git: &Git, worktree: &Path) -> Option<LeftOut> {
    let queries = RepositoryQueries::new(git, None, worktree);
    let stats = recorded_stats(&queries.output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    let skipped = |path: &Vec<u8>| stats.get(path).and_then(|recorded| recorded.get("flags")).and_then(|flags| u32::from_str_radix(flags, 16).ok()).is_some_and(|flags| flags & (SKIP_WORKTREE | INTENT_TO_ADD) == SKIP_WORKTREE);
    let committed = match head_commit(&queries) {
        Some(head) => entries(&queries.output(LS_TREE_ALL.with(&[&head]), Vec::new(), Vec::new())?, Listing::Tree)?,
        None => BTreeMap::new(),
    };
    let mut found = LeftOut::default();
    for (path, (mode, object, stage)) in entries(&queries.output(LS_FILES_STAGE.call(), Vec::new(), Vec::new())?, Listing::Index)? {
        if stage != b"0" || !skipped(&path) || !nothing_at(worktree, &path) {
            continue;
        }
        if committed.get(&path).is_some_and(|held| held.0 == mode && held.1 == object) {
            found.as_committed.insert(path);
        } else {
            found.staged.insert(path, (mode, object));
        }
    }
    Some(found)
}

/// Tell whether a folder has nothing at a path, and only folders on the way to it.
fn nothing_at(worktree: &Path, path: &[u8]) -> bool {
    let Some(relative) = path_of_bytes(path) else { return false };
    let missing = |at: &Path| fs::symlink_metadata(at).is_err_and(|error| error.kind() == ErrorKind::NotFound);
    let on_the_way = relative.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).map(|folder| worktree.join(folder));
    missing(&worktree.join(&relative)) && on_the_way.into_iter().all(|folder| missing(&folder) || fs::symlink_metadata(&folder).is_ok_and(|found| found.is_dir()))
}
