//! What a local `saw discard` is given: the engine's planner to find the repositories, git to delete their fix branches, and the GitHub sign-in to close their pull requests.

use std::io;
use std::path::{Path, PathBuf};

use saw_act::fix::{FixVerdict, OriginRemoteCopies, discard_fix_branches, ref_exists};
use saw_act::pull_request::close_fix_pull_requests;
use saw_act::remediator::FixServices;
use saw_engine::planner::no_repository_in;
use saw_engine::scan::LocalRun;
use saw_git::Git;
use saw_git::origin::origin_slug;
use saw_git::remote::{GithubCloner, GithubToken};
use saw_model::fix_branch::FIX_BRANCH;
use saw_model::fix_report::discarded::DiscardOutcome;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::{self, Request};
use saw_platform::sandbox::scratch::Scratch;
use saw_present::fix_report::discard_line::{DiscardDone, discard_line, kept_branch_line, no_pull_request_line};
use saw_ui::live_output::show_spinner_while;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::commands::fix::{github_sign_in_lines, open_fix_pull_requests_check, planned_repositories, repository_token};

/// The engine's run, git, a scratch folder, the environment, the targets the config names and the folder the operator stands in.
pub struct LocalDiscard<'a> {
    pub run: &'a LocalRun<'a>,
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub environment: &'a Environment,
    pub configured: Vec<String>,
    pub working_folder: PathBuf,
    pub live: bool,
}

impl LocalDiscard<'_> {
    /// Turn a spinner beside a repository's folder while something of it is discarded.
    fn discarding<T>(&self, repo: &Path, work: impl FnOnce() -> T) -> T {
        show_spinner_while(&format!("discarding in {}…", shown_from(repo, &self.run.home)), &mut io::stderr(), self.live, work)
    }
}

/// Delete a repository's fix branches, locally and on its origin, and say what became of them, the repository named by its GitHub slug, else by its folder.
pub fn branch_outcome(git: &Git, scratch: &Scratch, repo: &Path, home: &Path) -> DiscardOutcome {
    let name = origin_slug(git, repo).unwrap_or_else(|| shown_from(repo, home));
    let done = discard_fix_branches(git, repo, Some(&OriginRemoteCopies { git, scratch, repo }));
    let folder = repo.display().to_string();
    let said = DiscardDone { folder: &folder, deleted: &done.deleted, failed: &done.failed, kept: &done.kept, origin_unchecked: done.origin_unchecked, never_pushed: done.never_pushed };
    DiscardOutcome { line: if done.kept_a_local_branch() { kept_branch_line(&name, &said) } else { discard_line(&name, &said) }, complete: done.complete() }
}

/// Close the open pull requests a repository's fix branches head on its GitHub origin, and say what became of them.
pub fn pull_request_outcome(git: &Git, repo: &Path, home: &Path, token: Option<&str>) -> Result<DiscardOutcome, String> {
    let Some(slug) = origin_slug(git, repo) else { return Ok(DiscardOutcome::done(no_pull_request_line(&shown_from(repo, home)))) };
    let heads = GithubCloner::new(git, token.map(|token| GithubToken::new(token.to_string()))).branches_starting(&slug, FIX_BRANCH);
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    Ok(close_fix_pull_requests(&transport, &slug, heads.as_deref(), token))
}

/// Write a folder with the home written `~`.
fn shown_from(repo: &Path, home: &Path) -> String {
    repo.display().to_string().replace(&home.display().to_string(), "~")
}

impl FixServices for LocalDiscard<'_> {
    type Verdict = FixVerdict;

    fn home(&self) -> PathBuf {
        self.run.home.clone()
    }

    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        self.run.bare_run_targets(&self.configured)
    }

    fn enclosing_repo_root(&self) -> PathBuf {
        self.working_folder.clone()
    }

    fn local_repos(&self, patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        planned_repositories(self.run, patterns)
    }

    fn no_repository_in(&self, patterns: &[SurrogateText]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw discard")
    }

    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        github_sign_in_lines(self.environment)
    }

    fn preflight(&self, token: Option<&str>) -> Option<String> {
        open_fix_pull_requests_check(token, self.environment)
    }

    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        repository_token(token, source, origin_slug(self.git, repo).as_deref(), self.environment)
    }

    fn ref_exists(&self, repo: &Path, name: &str) -> bool {
        ref_exists(self.git, repo, name)
    }

    fn attended(&self) -> bool {
        false
    }

    fn prepare_fix(&self, _repo: &Path, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<FixVerdict>, String> {
        Err("saw discard prepares no fix".to_string())
    }

    fn submit_fix_pr(&self, _repo: &Path, _token: Option<&str>, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<FixVerdict>, String> {
        Err("saw discard opens no pull request".to_string())
    }

    fn discard_branch(&self, repo: &Path) -> Result<DiscardOutcome, String> {
        Ok(self.discarding(repo, || branch_outcome(self.git, self.scratch, repo, &self.run.home)))
    }

    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<DiscardOutcome, String> {
        self.discarding(repo, || pull_request_outcome(self.git, repo, &self.run.home, token))
    }
}
