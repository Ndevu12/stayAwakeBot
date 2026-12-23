//! Publishes a branch to GitHub over HTTPS with the token, then over SSH, or writes it to a patch.

use std::path::Path;
use std::time::Duration;

use saw_git::Git;
use saw_git::remote::{GithubCloner, GithubToken, branch_patch, publish_head};
use saw_platform::sandbox::scratch::Scratch;

use super::submit::BranchPublisher;

/// The operator's repository whose branch is published, and what reaches GitHub.
pub struct GithubPublisher<'a> {
    git: &'a Git,
    scratch: &'a Scratch,
    repo: &'a Path,
    github: GithubCloner<'a>,
}

impl<'a> GithubPublisher<'a> {
    /// Publish a repository's branches, with a token when there is one.
    pub fn new(git: &'a Git, scratch: &'a Scratch, repo: &'a Path, token: Option<&str>) -> GithubPublisher<'a> {
        GithubPublisher { git, scratch, repo, github: GithubCloner::new(git, token.map(|token| GithubToken::new(token.to_string()))) }
    }
}

impl BranchPublisher for GithubPublisher<'_> {
    fn push(&self, slug: &str, branch: &str) -> Result<(), String> {
        publish_head(self.git, self.scratch, &self.github, self.repo, slug, branch, None)
    }

    fn patch(&self, branch: &str) -> Option<String> {
        branch_patch(self.git, self.scratch, self.repo, branch)
    }

    fn pause(&self, wait: Duration) {
        std::thread::sleep(wait);
    }
}
