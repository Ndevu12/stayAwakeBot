//! Runs git commands as a pipeline, each reading what the one before it writes.

use super::{Git, GitError, Pass, Request, prepare, within_deadline};
use saw_platform::programs::piped;

impl Git {
    /// Run git commands as a pipeline within a pass when one is given, giving whether every one succeeded.
    pub fn run_piped(&self, pass: Option<&Pass>, requests: &[Request]) -> Result<bool, GitError> {
        let mut invocations = Vec::new();
        for request in requests {
            if let (Some(pass), Some(repo)) = (pass, request.repo)
                && pass.would_wait(self, repo)
            {
                let sub = request.call.first_word();
                pass.record(format!("git {sub} was not run: every git command would wait on the configuration of {}", repo.display()));
                return Err(GitError::WouldWait(repo.to_path_buf()));
            }
            invocations.push(within_deadline(prepare(request, self.program.as_deref(), &self.folders, &self.inherited)?, self.deadline)?);
        }
        piped::run_piped(&invocations).map_err(GitError::NotRun)
    }
}
