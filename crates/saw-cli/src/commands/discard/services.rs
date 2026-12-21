//! What a local `saw discard` is given: the engine's planner to find the repositories, and git to delete their fix branches.

use std::path::{Path, PathBuf};

use saw_act::fix::{FixVerdict, discard_fix_branches, ref_exists};
use saw_act::remediator::FixServices;
use saw_engine::planner::{bare_run_targets, no_repository_in};
use saw_engine::scan::LocalRun;
use saw_git::Git;
use saw_git::origin::origin_slug;
use saw_present::fix_report::discard_line::{DiscardDone, discard_line, kept_branch_line, no_pull_request_line};

use crate::commands::fix::planned_repositories;

/// The engine's run, git, the targets the config names and the folder the operator stands in.
pub struct LocalDiscard<'a> {
    pub run: &'a LocalRun<'a>,
    pub git: &'a Git,
    pub configured: Vec<String>,
    pub working_folder: PathBuf,
}

/// Delete a repository's local fix branches and say what became of them, the repository named by its GitHub slug, else by its folder.
pub fn branch_outcome(git: &Git, repo: &Path, home: &Path) -> String {
    let name = origin_slug(git, repo).unwrap_or_else(|| shown_from(repo, home));
    let done = discard_fix_branches(git, repo);
    if done.kept_a_local_branch() {
        return kept_branch_line(&name, &done.deleted, &done.failed);
    }
    discard_line(&name, &DiscardDone { deleted: &done.deleted, failed: &done.failed, origin_unchecked: done.origin_unchecked, never_pushed: false })
}

/// Say that a repository with no GitHub origin has no pull request to close.
pub fn pull_request_outcome(git: &Git, repo: &Path, home: &Path) -> Result<String, String> {
    match origin_slug(git, repo) {
        None => Ok(no_pull_request_line(&shown_from(repo, home))),
        Some(_) => Err("closing a pull request is not yet available in this build".to_string()),
    }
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

    fn bare_run_targets(&self) -> Vec<String> {
        bare_run_targets(&self.configured, &self.run.home)
    }

    fn enclosing_repo_root(&self) -> PathBuf {
        self.working_folder.clone()
    }

    fn local_repos(&self, patterns: &[String], _sweep: bool) -> Vec<PathBuf> {
        planned_repositories(self.run, patterns)
    }

    fn no_repository_in(&self, patterns: &[String]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw discard")
    }

    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        (None, None)
    }

    fn preflight(&self, _token: Option<&str>) -> Option<String> {
        None
    }

    fn act_token(&self, token: Option<&str>, _source: Option<&str>, _repo: &Path) -> (Option<String>, Option<String>) {
        (token.map(str::to_string), None)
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

    fn discard_branch(&self, repo: &Path) -> Result<String, String> {
        Ok(branch_outcome(self.git, repo, &self.run.home))
    }

    fn discard_pr(&self, repo: &Path, _token: Option<&str>) -> Result<String, String> {
        pull_request_outcome(self.git, repo, &self.run.home)
    }
}
