//! Counts what a repository's history holds beyond the commit checked out: its commits and the
//! references under a prefix.

use saw_utils::characters::{is_line_boundary, is_space};

use crate::calls::{FOR_EACH_REF_NAMES_UNDER, REV_LIST_COUNT_HEAD};
use crate::repository_queries::RepositoryQueries;

/// Ask how many commits HEAD reaches. Takes the queries. Returns git's answer, empty when it gave
/// none.
pub fn commit_count(queries: &RepositoryQueries<'_>) -> String {
    queries.text(REV_LIST_COUNT_HEAD.call())
}

/// Count the references under a prefix. Takes the queries and the prefix. Returns the count, zero
/// when they cannot be listed.
pub fn refs_under(queries: &RepositoryQueries<'_>, prefix: &str) -> i64 {
    let listed = queries.text(FOR_EACH_REF_NAMES_UNDER.with(&[prefix]));
    listed.split(is_line_boundary).filter(|line| !line.chars().all(is_space)).count() as i64
}
