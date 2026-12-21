//! Publishes the fix branch with git: pushed over HTTPS with the token, or written to a patch.

use std::path::Path;
use std::time::Duration;

use saw_git::Git;
use saw_git::remote::{GithubToken, branch_patch, push_branch};
use saw_platform::sandbox::scratch::Scratch;

use super::submit::BranchPublisher;

/// The operator's repository whose fix branch is published, and what publishes it.
pub struct GitPublisher<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
    pub token: Option<&'a GithubToken>,
}

impl BranchPublisher for GitPublisher<'_> {
    fn push(&self, slug: &str, branch: &str) -> Result<(), String> {
        push_branch(self.git, self.scratch, self.repo, slug, branch, self.token)
    }

    fn patch(&self, branch: &str) -> Option<String> {
        branch_patch(self.git, self.scratch, self.repo, branch)
    }

    fn pause(&self, wait: Duration) {
        std::thread::sleep(wait);
    }
}
