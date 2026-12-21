//! The fix branches on a checkout's origin, reached over git's own transport with the operator's own login.

use std::path::Path;

use saw_git::Git;
use saw_git::remote::{delete_origin_branch, origin_branches_starting};
use saw_model::fix_branch::FIX_BRANCH;
use saw_platform::sandbox::scratch::Scratch;

use super::discarded::OriginCopies;

/// A checkout's origin, its fix branches listed and deleted the way `git push` reaches it.
pub struct OriginRemoteCopies<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
}

impl OriginCopies for OriginRemoteCopies<'_> {
    fn listed(&self) -> Option<Vec<String>> {
        origin_branches_starting(self.git, self.repo, FIX_BRANCH)
    }

    fn deleted(&self, branch: &str) -> bool {
        delete_origin_branch(self.git, self.scratch, self.repo, branch)
    }
}
