//! Asks git what a repository tracks and stores, for telling a kept copy of a file from one git
//! already holds: its top folder, the paths its index and HEAD name, and the versions of a path.

mod versions;

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::Call;
use crate::calls::{CONFIG_IGNORE_CASE, LS_FILES, LS_TREE_NAMES_AT, REV_PARSE_OBJECT_FORMAT, REV_PARSE_SUPERPROJECT, REV_PARSE_TOP_LEVEL};
use crate::repository_queries::RepositoryQueries;

pub use versions::{committed_versions, versions_at_head};

/// Ask the top folder of the repository's working tree. Takes the queries. Returns git's answer,
/// or None.
pub fn top_level(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(REV_PARSE_TOP_LEVEL.call(), Vec::new(), Vec::new())
}

/// Ask the top folder of the repository this one is a submodule of, nothing when it is none, None when git could not say.
pub fn superproject(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(REV_PARSE_SUPERPROJECT.call(), Vec::new(), Vec::new())
}

/// List the paths the index names, each byte that is not UTF-8 kept in a lone surrogate, None when git could not say.
pub fn index_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<SurrogateText>> {
    if queries.revision().is_some() {
        return head_paths(queries);
    }
    listed(queries, LS_FILES.call())
}

/// List the paths HEAD stores, None when git could not say.
pub fn head_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<SurrogateText>> {
    listed(queries, LS_TREE_NAMES_AT.with(&[queries.read_at()]))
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

/// Read the paths a listing call names, None when git could not say.
fn listed(queries: &RepositoryQueries<'_>, call: Call) -> Option<BTreeSet<SurrogateText>> {
    let listed = queries.output(call, Vec::new(), Vec::new())?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(decoded).collect())
}
