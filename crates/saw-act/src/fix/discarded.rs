//! Deletes the fix branches `saw fix` left in a checkout and on its origin, never one a checkout has checked out.

use std::path::Path;

use saw_git::Git;
use saw_git::branch_deletion::{branches_starting, delete_unheld_branch};
use saw_git::origin::origin_url;
use saw_model::fix_branch::FIX_BRANCH;

/// The origin's copies of the fix branches.
pub trait OriginCopies {
    /// List the origin's fix branches, none when the origin could not be listed.
    fn listed(&self) -> Option<Vec<String>>;
    /// Delete one of the origin's branches, telling whether it is gone.
    fn deleted(&self, branch: &str) -> bool;
}

/// What deleting a checkout's fix branches did: each branch deleted and kept, whether the origin went unchecked, and whether it held none.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiscardedBranches {
    pub deleted: Vec<String>,
    pub failed: Vec<String>,
    pub origin_unchecked: bool,
    pub never_pushed: bool,
}

impl DiscardedBranches {
    /// Tell whether a local fix branch was kept.
    pub fn kept_a_local_branch(&self) -> bool {
        self.failed.iter().any(|branch| branch.starts_with("local "))
    }
}

/// Delete every local fix branch of a checkout, then every copy its origin lists.
pub fn discard_fix_branches(git: &Git, repo: &Path, origin: Option<&dyn OriginCopies>) -> DiscardedBranches {
    let mut done = DiscardedBranches::default();
    for tip in branches_starting(git, repo, FIX_BRANCH) {
        let named = format!("local {}", tip.name);
        if delete_unheld_branch(git, repo, &tip) { done.deleted.push(named) } else { done.failed.push(named) }
    }
    let copies = origin.and_then(OriginCopies::listed);
    done.origin_unchecked = copies.is_none() && origin_url(git, repo).is_some();
    for branch in copies.iter().flatten() {
        let named = format!("remote {branch}");
        if origin.is_some_and(|origin| origin.deleted(branch)) { done.deleted.push(named) } else { done.failed.push(named) }
    }
    done.never_pushed = copies.is_some_and(|copies| copies.is_empty()) && !done.deleted.is_empty();
    done
}
