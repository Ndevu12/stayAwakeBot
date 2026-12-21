//! Lists what replacing a merge with a reconstruction would lose of what the merge recorded.

use std::collections::BTreeSet;
use std::path::Path;

use crate::calls::{DIFF_NAMES_BETWEEN, LS_TREE_NAMES_OF_A_COMMIT};
use crate::{Call, Git, Request};

/// List every path where `reconstructed_tree` fails to reproduce what `merge` recorded, every path
/// the merge holds when git cannot compare them, None when git cannot list those either.
pub fn discarded_delta(git: &Git, repo: &Path, merge: &str, reconstructed_tree: &str) -> Option<Vec<Vec<u8>>> {
    names(git, repo, DIFF_NAMES_BETWEEN.with(&[merge, reconstructed_tree])).or_else(|| names(git, repo, LS_TREE_NAMES_OF_A_COMMIT.with(&[merge])))
}

/// Read git's NUL-separated paths, sorted and each once, None when git gave no answer.
fn names(git: &Git, repo: &Path, call: Call) -> Option<Vec<Vec<u8>>> {
    let listed = git.run(&Request::new(Some(repo), call)).ok().filter(|done| done.succeeded())?.stdout;
    let unique: BTreeSet<Vec<u8>> = listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(<[u8]>::to_vec).collect();
    Some(unique.into_iter().collect())
}
