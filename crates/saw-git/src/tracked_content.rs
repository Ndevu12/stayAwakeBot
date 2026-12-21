//! Lists what git says a folder of a repository holds: the files it tracks and the untracked
//! entries it ignores.

use std::path::Path;

use crate::calls::{LS_FILES, LS_FILES_IGNORED};
use crate::repository_queries::RepositoryQueries;
use crate::{Git, Pass};

/// The files git tracks under a folder and the untracked entries it ignores there, each named by
/// git's bytes relative to the folder, an ignored folder ending in `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackedContent {
    pub tracked: Vec<Vec<u8>>,
    pub ignored: Vec<Vec<u8>>,
}

/// List the files git tracks under a folder and the untracked entries it ignores there, None when
/// git could not say or every git command there would wait.
pub fn tracked_content(git: &Git, pass: Option<&Pass>, folder: &Path) -> Option<TrackedContent> {
    if pass.is_some_and(|pass| pass.would_wait(git, folder)) {
        return None;
    }
    let queries = RepositoryQueries::new(git, pass, folder);
    let tracked = queries.output(LS_FILES.call(), Vec::new(), Vec::new())?;
    let ignored = queries.output(LS_FILES_IGNORED.call(), Vec::new(), Vec::new())?;
    Some(TrackedContent { tracked: entries(&tracked), ignored: entries(&ignored) })
}

fn entries(listed: &[u8]) -> Vec<Vec<u8>> {
    listed.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()).map(<[u8]>::to_vec).collect()
}
