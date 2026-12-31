//! Copies a GitHub repository to a bare mirror of every ref, and fetches into it the commits GitHub
//! still serves by id after a push moved every ref off them.

use std::path::Path;

use super::{CLONE_TIME_LIMIT, GithubCloner, Reach};
use crate::Request;
use crate::calls::{CLONE_GITHUB_MIRROR, FETCH_GITHUB_COMMITS};

/// The most commit ids one fetch asks for.
pub const COMMITS_PER_FETCH: usize = 50;

impl GithubCloner<'_> {
    /// Clones a repository to a bare mirror in a folder of a saw run, over each transport in turn.
    /// Tells whether a clone succeeded.
    pub fn mirror_into(&self, slug: &str, destination: &Path) -> bool {
        let mut attempt = |reach: &Reach<'_>| {
            let call = CLONE_GITHUB_MIRROR.with_bytes(&[reach.url.as_bytes(), destination.as_os_str().as_encoded_bytes()]);
            let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: CLONE_TIME_LIMIT, ..Request::new(None, call) };
            self.runner.run(&request).ok()
        };
        self.reach(slug, &mut attempt).is_some_and(|done| done.succeeded())
    }

    /// Fetches the named commits into a mirror saw made, fifty to a fetch, each id of a refused fetch
    /// asked for again on its own.
    pub fn fetch_commits_into(&self, slug: &str, mirror: &Path, commits: &[String]) {
        crate::own(mirror);
        for chunk in commits.chunks(COMMITS_PER_FETCH) {
            if !self.fetch_some(slug, mirror, chunk) && chunk.len() > 1 {
                for commit in chunk {
                    self.fetch_some(slug, mirror, std::slice::from_ref(commit));
                }
            }
        }
        crate::disown(mirror);
    }

    /// Fetches some commits into a mirror over each transport in turn. Tells whether a fetch succeeded.
    fn fetch_some(&self, slug: &str, mirror: &Path, commits: &[String]) -> bool {
        let mut attempt = |reach: &Reach<'_>| {
            let mut values: Vec<&str> = vec![&reach.url];
            values.extend(commits.iter().map(String::as_str));
            let call = FETCH_GITHUB_COMMITS.with(&values);
            let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: CLONE_TIME_LIMIT, ..Request::new(Some(mirror), call) };
            self.runner.run(&request).ok()
        };
        self.reach(slug, &mut attempt).is_some_and(|done| done.succeeded())
    }
}
