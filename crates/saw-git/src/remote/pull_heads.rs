//! Clones a GitHub repository whole with the head of every pull request, which GitHub keeps after a
//! push moved the branch the pull request came from.

use std::path::Path;

use super::{CLONE_TIME_LIMIT, GithubCloner, Reach};
use crate::Request;
use crate::calls::FETCH_GITHUB_PULL_HEADS;

/// A whole clone saw made, and whether it holds the repository's pull-request heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WholeClone {
    pub pull_heads_read: bool,
}

impl GithubCloner<'_> {
    /// Clones a repository's whole history and its pull-request heads into a folder of a saw run.
    /// Gives none when no clone succeeded.
    pub fn clone_whole_with_pull_heads(&self, slug: &str, destination: &Path) -> Option<WholeClone> {
        if !self.clone_whole_into(slug, destination) {
            return None;
        }
        crate::own(destination);
        let pull_heads_read = self.fetch_pull_heads_into(slug, destination);
        crate::disown(destination);
        Some(WholeClone { pull_heads_read })
    }

    /// Fetches every pull-request head into a clone saw made, over each transport in turn. Tells whether a fetch succeeded.
    fn fetch_pull_heads_into(&self, slug: &str, clone: &Path) -> bool {
        let mut attempt = |reach: &Reach<'_>| {
            let call = FETCH_GITHUB_PULL_HEADS.with(&[&reach.url]);
            let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: CLONE_TIME_LIMIT, ..Request::new(Some(clone), call) };
            self.runner.run(&request).ok()
        };
        self.reach(slug, &mut attempt).is_some_and(|done| done.succeeded())
    }
}
