//! Asks git read-only questions about the repository a checkout belongs to.

use std::path::Path;

use saw_platform::programs::Finished;

use crate::blob_ids::blob_ids;
use crate::{Context, Git, Pass, Request};

/// The git a checkout's reading asks, and the repository it asks about.
pub struct RepositoryQueries<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    repo: &'a Path,
}

impl<'a> RepositoryQueries<'a> {
    /// Build the queries. Takes the git to ask, the pass or none, and the repository. Returns them.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, repo: &'a Path) -> RepositoryQueries<'a> {
        RepositoryQueries { git, pass, repo }
    }

    /// Run a read-only command. Takes the arguments, which end with `--` when paths follow, the
    /// paths named byte for byte, and the bytes fed to it. Returns its output, or None when it did
    /// not succeed.
    pub(crate) fn output(&self, args: &[&str], paths: Vec<Vec<u8>>, fed: Vec<u8>) -> Option<Vec<u8>> {
        let mut request = Request::new(Context::Untrusted, Some(self.repo), args);
        request.paths = paths;
        request.stdin = Some(fed);
        let finished = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        finished.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Run a read-only command and read its output as text. Takes the arguments. Returns the text,
    /// empty when the command did not succeed.
    pub(crate) fn text(&self, args: &[&str]) -> String {
        self.output(args, Vec::new(), Vec::new()).map(|output| String::from_utf8_lossy(&output).into_owned()).unwrap_or_default()
    }

    /// Name the blob git would store for each piece of content. Takes the contents. Returns their
    /// object ids in order, or None for a question git could not answer.
    pub fn blob_ids(&self, contents: &[&[u8]]) -> Option<Vec<String>> {
        blob_ids(self.git, self.pass, self.repo, contents)
    }
}
