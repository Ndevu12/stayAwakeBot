//! Asks git what a repository tracks and stores, for telling a kept copy of a file from one git
//! already holds: its top folder, the paths its index and HEAD name, and the versions of a path.

mod versions;

use std::collections::BTreeSet;

use crate::Call;
use crate::calls::{CONFIG_IGNORE_CASE, LS_FILES, LS_TREE_HEAD_NAMES, REV_PARSE_OBJECT_FORMAT, REV_PARSE_TOP_LEVEL};
use crate::repository_queries::RepositoryQueries;

pub use versions::{committed_versions, versions_at_head};

/// Ask the top folder of the repository's working tree. Takes the queries. Returns git's answer,
/// or None.
pub fn top_level(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(REV_PARSE_TOP_LEVEL.call(), Vec::new(), Vec::new())
}

/// List the paths the index names. Takes the queries. Returns them, or None when git could not say.
pub fn index_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<String>> {
    listed(queries, LS_FILES.call())
}

/// List the paths HEAD stores. Takes the queries. Returns them, or None when git could not say.
pub fn head_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<String>> {
    listed(queries, LS_TREE_HEAD_NAMES.call())
}

/// Ask the repository's object format. Takes the queries. Returns git's answer, or None.
pub fn object_format(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(REV_PARSE_OBJECT_FORMAT.call(), Vec::new(), Vec::new())
}

/// Tell whether the repository treats names that differ only in case as one. Takes the queries.
/// Returns the answer, no when git does not say yes.
pub fn folds_case(queries: &RepositoryQueries<'_>) -> bool {
    queries.text(CONFIG_IGNORE_CASE.call()).trim() == "true"
}

/// Read the paths a listing call names.
fn listed(queries: &RepositoryQueries<'_>, call: Call) -> Option<BTreeSet<String>> {
    let listed = queries.output(call, Vec::new(), Vec::new())?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(|path| String::from_utf8_lossy(path).into_owned()).collect())
}
