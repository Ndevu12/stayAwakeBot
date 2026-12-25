//! Lists the tracked files written into a working tree from a moment on.

use std::collections::BTreeSet;
use std::path::Path;

use saw_platform::files::path_of_bytes;
use saw_platform::files::sighting::sighted;

use crate::calls::LS_FILES;
use crate::repository_queries::RepositoryQueries;

/// How far a file's time and a process's may disagree, in nanoseconds.
const CLOCK_SLACK: i128 = 2_000_000_000;

/// List the tracked files written from a moment on, in nanoseconds after the epoch, None for a listing git could not give.
pub fn files_written_since(queries: &RepositoryQueries<'_>, root: &Path, moment: i128) -> Option<BTreeSet<Vec<u8>>> {
    let is_fresh = |name: &Vec<u8>| {
        let seen = path_of_bytes(name).and_then(|path| sighted(&root.join(path)).ok());
        seen.is_some_and(|seen| seen.changed.max(seen.modified) >= moment - CLOCK_SLACK)
    };
    Some(files_tracked(queries)?.into_iter().filter(is_fresh).collect())
}

/// List the files the index tracks, None for a listing git could not give.
pub fn files_tracked(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<Vec<u8>>> {
    let tracked = queries.output(LS_FILES.call(), Vec::new(), Vec::new())?;
    Some(tracked.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect())
}
