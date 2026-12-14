//! Asks git what a repository tracks and stores, for telling a kept copy of a file from one git
//! already holds: its top folder, the paths its index and HEAD name, and the versions of a path.

mod versions;

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::repository_queries::RepositoryQueries;

pub use versions::{committed_versions, versions_at_head};

/// Ask the top folder of the repository's working tree. Takes the queries. Returns git's answer,
/// or None.
pub fn top_level(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(&["rev-parse", "--show-toplevel"], Vec::new(), Vec::new())
}

/// List the paths the index names. Takes the queries. Returns them as main holds them, each byte
/// that is not UTF-8 kept in a lone surrogate, or None when git could not say.
pub fn index_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<SurrogateText>> {
    listed(queries, &["ls-files", "-z"])
}

/// List the paths HEAD stores. Takes the queries. Returns them as main holds them, or None when git
/// could not say.
pub fn head_paths(queries: &RepositoryQueries<'_>) -> Option<BTreeSet<SurrogateText>> {
    listed(queries, &["ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD"])
}

/// Ask the repository's object format. Takes the queries. Returns git's answer, or None.
pub fn object_format(queries: &RepositoryQueries<'_>) -> Option<Vec<u8>> {
    queries.output(&["rev-parse", "--show-object-format"], Vec::new(), Vec::new())
}

/// Tell whether the repository treats names that differ only in case as one. Takes the queries.
/// Returns the answer, no when git does not say yes.
pub fn folds_case(queries: &RepositoryQueries<'_>) -> bool {
    queries.text(&["config", "--get", "--type=bool", "core.ignorecase"]).trim() == "true"
}

/// Run a git listing. Takes the queries and the arguments. Returns the paths it names, or None when
/// git could not say.
fn listed(queries: &RepositoryQueries<'_>, args: &[&str]) -> Option<BTreeSet<SurrogateText>> {
    let listed = queries.output(args, Vec::new(), Vec::new())?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(decoded).collect())
}
