//! Starts git commands whose output saw reads while it runs.

use std::path::Path;

use super::{Context, Git, GitError, Pass, Request, prepare, reads_named_configuration_only, within_deadline};
use saw_platform::programs::streaming::{self, Streaming};

impl Git {
    /// Start one command whose output is read while it runs, within a pass when one is given. Takes
    /// the pass or none, and the request. Returns the running command, or why it did not start.
    pub fn stream(&self, pass: Option<&Pass>, request: &Request) -> Result<Streaming, GitError> {
        if let (Some(pass), Some(repo)) = (pass, request.repo) {
            if !reads_named_configuration_only(request) && pass.would_wait(self, repo) {
                let sub = request.args.first().cloned().unwrap_or_default();
                pass.record(format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display()));
                return Err(GitError::WouldWait(repo.to_path_buf()));
            }
        }
        let invocation = within_deadline(prepare(request, self.program.as_deref(), &self.folders, &self.inherited)?, self.deadline)?;
        streaming::start(&invocation).map_err(GitError::NotRun)
    }
}

/// Start reading the blob a repository stores under an id, within a pass when one is given. Takes
/// the git, the pass or none, the repository and the blob's id. Returns the running read, or why it
/// did not start.
pub fn stream_blob(git: &Git, pass: Option<&Pass>, repo: &Path, oid: &str) -> Result<Streaming, GitError> {
    let request = Request::new(Context::Untrusted, Some(repo), &["cat-file", "blob", oid]);
    git.stream(pass, &request)
}
