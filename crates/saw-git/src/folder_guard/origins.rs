//! Tells which of the operator's own settings a repository controls: those git read from a file that
//! lies inside a git repository, such as one a dotfiles repository holds.

use std::path::Path;

use super::lies_inside_a_repository;

const OPERATOR_SCOPES: [&str; 2] = ["system", "global"];
const FILE_ORIGIN: &str = "file:";

/// Tell whether a setting git lists with a scope and an origin is the operator's own scope read from
/// a file a repository controls, or from no file at all. Relative files are read from a place.
pub fn controlled_by_a_repository(scope: &str, origin: &str, place: &Path) -> bool {
    if !OPERATOR_SCOPES.contains(&scope) {
        return false;
    }
    match origin.strip_prefix(FILE_ORIGIN) {
        Some(file) => lies_inside_a_repository(&place.join(file)),
        None => true,
    }
}

/// Tell whether a scope is one of the operator's own: system or global.
pub fn is_operator_scope(scope: &str) -> bool {
    OPERATOR_SCOPES.contains(&scope)
}
