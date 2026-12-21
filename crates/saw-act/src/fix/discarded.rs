//! Deletes the fix branches `saw fix` left in a checkout, never one a checkout has checked out.

use std::path::Path;

use saw_git::Git;
use saw_git::branch_deletion::{branches_starting, delete_unheld_branch};
use saw_git::origin::origin_url;
use saw_model::fix_branch::FIX_BRANCH;

/// What deleting a checkout's fix branches did: each branch deleted and kept, and whether its origin went unchecked for a copy.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiscardedBranches {
    pub deleted: Vec<String>,
    pub failed: Vec<String>,
    pub origin_unchecked: bool,
}

impl DiscardedBranches {
    /// Tell whether a local fix branch was kept.
    pub fn kept_a_local_branch(&self) -> bool {
        self.failed.iter().any(|branch| branch.starts_with("local "))
    }
}

/// Delete every local fix branch of a checkout, and tell whether it has an origin whose copies stay unlisted.
pub fn discard_fix_branches(git: &Git, repo: &Path) -> DiscardedBranches {
    let mut done = DiscardedBranches::default();
    for tip in branches_starting(git, repo, FIX_BRANCH) {
        let named = format!("local {}", tip.name);
        if delete_unheld_branch(git, repo, &tip) { done.deleted.push(named) } else { done.failed.push(named) }
    }
    done.origin_unchecked = origin_url(git, repo).is_some();
    done
}
