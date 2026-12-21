//! What the remediator is given: the progress it reports to, and the parts of a fix the engine and the
//! PR flow provide.

use std::path::{Path, PathBuf};

use super::outcome::Grade;

/// What the remediator reads from a repository's fix verdict.
pub trait FixVerdict {
    /// The operator's remaining work for the repository.
    fn grade(&self) -> Grade;
    /// Tell whether the run changed the checkout or prepared a branch against the base.
    fn acted(&self) -> bool;
    /// Write the verdict for the operator, attended or not.
    fn render(&self, attended: bool) -> String;
}

/// What the remediator reads from a repository's amend.
pub trait AmendResult {
    /// Tell whether a person has to look at it.
    fn needs_review(&self) -> bool;
    /// Write its one-line outcome.
    fn line(&self) -> String;
}

/// Where a run reports its progress.
pub trait Progress {
    /// Tell whether the live per-repository spinners run.
    fn enabled(&self) -> bool;
    /// Print one line.
    fn line(&self, text: &str);
    /// Say which target the run is on, counted from one.
    fn target(&self, label: &str, index: usize, of: usize);
    /// Say how many steps the run takes.
    fn start(&self, steps: usize);
}

/// The parts of a local fix or discard that come from configuration, credentials, git and the PR flow.
pub trait FixServices {
    type Verdict: FixVerdict;
    /// The operator's home folder, which `~` names.
    fn home(&self) -> PathBuf;
    /// The folders and patterns a bare run sweeps.
    fn bare_run_targets(&self) -> Vec<String>;
    /// The repository the operator is standing in.
    fn enclosing_repo_root(&self) -> PathBuf;
    /// The repositories the patterns name, swept or each one's enclosing repository.
    fn local_repos(&self, patterns: &[String], sweep: bool) -> Vec<PathBuf>;
    /// The sentence that says no repository was found in the patterns.
    fn no_repository_in(&self, patterns: &[String]) -> String;
    /// The operator's token and where it came from.
    fn resolve_token(&self) -> (Option<String>, Option<String>);
    /// Why the token may not open a fix PR, None when it may.
    fn preflight(&self, token: Option<&str>) -> Option<String>;
    /// The token that acts on one repository, or why none does.
    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>);
    /// Tell whether a ref exists in the repository.
    fn ref_exists(&self, repo: &Path, name: &str) -> bool;
    /// Tell whether the operator is there to be asked.
    fn attended(&self) -> bool;
    /// Open every item's fix before any is prepared, so the engine scans them together.
    fn open_all(&self, _items: &[(PathBuf, Option<String>)]) {}
    /// Prepare a fix branch for one repository and base, asking the operator when `ask`.
    fn prepare_fix(&self, repo: &Path, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<Self::Verdict>, String>;
    /// Prepare, push and open or update the fix PR for one repository and base.
    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<Self::Verdict>, String>;
    /// Delete the fix branch, locally and on the remote.
    fn discard_branch(&self, repo: &Path) -> Result<String, String>;
    /// Close the fix PR.
    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<String, String>;
}
