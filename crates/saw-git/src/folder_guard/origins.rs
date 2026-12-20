//! Tells which of the operator's own settings a repository controls: those git read from a file that
//! lies inside a git repository, such as one a dotfiles repository holds, or that saw cannot place.

use std::fs;
use std::path::Path;

use crate::git_dir_pointers::{finds_nothing, may_be_a_git_directory};

const OPERATOR_SCOPES: [&str; 2] = ["system", "global"];
const FILE_ORIGIN: &str = "file:";

/// Tell whether a setting git lists with a scope and an origin is the operator's own scope read from
/// no file, a file saw cannot resolve, or one saw cannot tell lies outside every repository and the
/// working tree a repository names. Relative files are read from a place.
pub fn controlled_by_a_repository(scope: &str, origin: &str, place: &Path, tree: Option<&Path>) -> bool {
    if !OPERATOR_SCOPES.contains(&scope) {
        return false;
    }
    let Some(file) = origin.strip_prefix(FILE_ORIGIN).filter(|file| !file.is_empty()) else { return true };
    let Ok(resolved) = fs::canonicalize(place.join(file)) else { return true };
    let in_the_tree = tree.is_some_and(|tree| fs::canonicalize(tree).map_or(true, |tree| resolved.starts_with(tree)));
    in_the_tree || !lies_outside_every_repository(&resolved)
}

/// Tell whether a resolved path lies outside every git repository above it: no folder at or above it
/// holds a `.git` or may be a git directory, and every lookup answered.
fn lies_outside_every_repository(resolved: &Path) -> bool {
    resolved.ancestors().all(|at| {
        let no_dot_git = fs::symlink_metadata(at.join(".git")).map_or_else(|error| finds_nothing(&error), |_| false);
        no_dot_git && !may_be_a_git_directory(at)
    })
}

/// Tell whether a scope is one of the operator's own: system or global.
pub fn is_operator_scope(scope: &str) -> bool {
    OPERATOR_SCOPES.contains(&scope)
}
