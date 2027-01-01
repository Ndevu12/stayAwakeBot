//! Makes the clone a remote scan reads: its last commits, or the whole repository with the head of
//! every pull request.

use std::path::Path;

use saw_git::remote::{GithubCloner, WholeClone};

/// Makes the clones a remote scan reads, each into a folder of a saw run.
pub trait RemoteCloning: Sync {
    /// Clones a repository's last commits. Tells whether a clone succeeded.
    fn clone_last_commits(&self, slug: &str, depth: i64, destination: &Path) -> bool;
    /// Clones a repository's whole history and its pull-request heads. Gives none when no clone succeeded.
    fn clone_whole_with_pull_heads(&self, slug: &str, destination: &Path) -> Option<WholeClone>;
}

impl RemoteCloning for GithubCloner<'_> {
    fn clone_last_commits(&self, slug: &str, depth: i64, destination: &Path) -> bool {
        self.clone_into(slug, depth, destination)
    }

    fn clone_whole_with_pull_heads(&self, slug: &str, destination: &Path) -> Option<WholeClone> {
        GithubCloner::clone_whole_with_pull_heads(self, slug, destination)
    }
}
