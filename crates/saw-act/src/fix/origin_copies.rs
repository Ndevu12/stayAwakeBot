//! The fix branches on a checkout's GitHub origin, reached over HTTPS.

use std::path::Path;

use saw_git::Git;
use saw_git::remote::{GithubToken, delete_github_branch, github_branches_starting};
use saw_model::fix_branch::FIX_BRANCH;
use saw_platform::sandbox::scratch::Scratch;

use super::discarded::OriginCopies;

/// A checkout's GitHub origin, its fix branches listed and deleted with the token given.
pub struct GithubOriginCopies<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
    pub slug: &'a str,
    pub token: Option<&'a GithubToken>,
}

impl OriginCopies for GithubOriginCopies<'_> {
    fn listed(&self) -> Option<Vec<String>> {
        github_branches_starting(self.git, self.slug, FIX_BRANCH, self.token)
    }

    fn deleted(&self, branch: &str) -> bool {
        delete_github_branch(self.git, self.scratch, self.repo, self.slug, branch, self.token)
    }
}
