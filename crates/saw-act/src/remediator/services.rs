//! What the remediator is given: the progress it reports to, and the parts of a fix the engine and the
//! PR flow provide.

use saw_model::fix_report::discarded::DiscardOutcome;
use saw_utils::encodings::surrogate_text::SurrogateText;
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
    /// Say why the run stops or leaves a repository out, also to a program that reads its progress.
    fn refusal(&self, text: &str) {
        self.line(text);
    }
    /// Run one step's work and show it underway, with a spinner when `spin`. The default shows nothing.
    fn step(&self, _label: &str, _spin: bool, work: &mut dyn FnMut()) {
        work();
    }
    /// Say which target the run is on, counted from one.
    fn target(&self, label: &str, index: usize, of: usize);
    /// Say how many steps the run takes.
    fn start(&self, steps: usize);
    /// Run a sweep of `total` targets on several workers, `work` telling what each target shows;
    /// shows nothing unless implemented.
    fn swept(&self, _total: usize, work: &mut dyn FnMut(&dyn SweepShown)) {
        work(&ShownNothing);
    }
}

/// Shows each target of a sweep on several workers when it starts and when it finishes.
pub trait SweepShown {
    /// Show a target as underway.
    fn started(&self, label: &str);
    /// Show a target as finished, with its tag, its detail and the block left under its line.
    fn finished(&self, label: &str, tag: &str, detail: &str, block: &str);
}

/// Shows no target of a sweep.
pub struct ShownNothing;

impl SweepShown for ShownNothing {
    fn started(&self, _label: &str) {}

    fn finished(&self, _label: &str, _tag: &str, _detail: &str, _block: &str) {}
}

/// The parts of a local fix or discard that come from configuration, credentials, git and the PR flow.
pub trait FixServices {
    type Verdict: FixVerdict;
    /// The operator's home folder, which `~` names.
    fn home(&self) -> PathBuf;
    /// The folders and patterns a bare run sweeps.
    fn bare_run_targets(&self) -> Vec<SurrogateText>;
    /// The repository the operator is standing in.
    fn enclosing_repo_root(&self) -> PathBuf;
    /// The repositories the patterns name, swept or each one's enclosing repository.
    fn local_repos(&self, patterns: &[SurrogateText], sweep: bool) -> Vec<PathBuf>;
    /// The sentence that says no repository was found in the patterns.
    fn no_repository_in(&self, patterns: &[SurrogateText]) -> String;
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
    /// Open every item's fix before any is prepared, for one engine scan of them all.
    fn open_all(&self, _items: &[(PathBuf, Option<String>)]) {}
    /// Prepare a fix branch for one repository and base, asking the operator when `ask`.
    fn prepare_fix(&self, repo: &Path, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<Self::Verdict>, String>;
    /// Prepare, push and open or update the fix PR for one repository and base.
    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<Self::Verdict>, String>;
    /// Delete the fix branch, locally and on the remote.
    fn discard_branch(&self, repo: &Path) -> Result<DiscardOutcome, String>;
    /// Close the fix PR.
    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<DiscardOutcome, String>;
}

/// The parts of a local fix whose items several workers act on at once.
pub trait FixOnWorkers: FixServices {
    /// What acts on the items of a sweep on several workers.
    type Workers<'w>: FixWorkers<Verdict = Self::Verdict>
    where
        Self: 'w;
    /// What acts on the items of a sweep on several workers, the fixes `open_all` opened handed to them.
    fn workers(&self) -> Self::Workers<'_>;
}

/// Acts on the items of a sweep on several workers, each worker building its own parts on its own thread.
pub trait FixWorkers: Sync {
    type Verdict: FixVerdict + Send;
    /// What one worker builds before its first item.
    type Worker;
    /// Build one worker's parts, or say why they could not be built.
    fn worker(&self) -> Result<Self::Worker, String>;
    /// The token that acts on one repository, or why none does.
    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>);
    /// Prepare a fix branch for one repository and base with a worker's parts.
    fn prepare_fix(&self, worker: &mut Self::Worker, repo: &Path, base: Option<&str>) -> Result<Option<Self::Verdict>, String>;
    /// Prepare, push and open or update the fix PR for one repository and base with a worker's parts.
    fn submit_fix_pr(&self, worker: &mut Self::Worker, repo: &Path, token: Option<&str>, base: Option<&str>) -> Result<Option<Self::Verdict>, String>;
}
