//! What a local `saw discard` is given: the engine's planner to find the repositories, git to delete their fix branches, and the GitHub sign-in.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use saw_act::fix::{FixVerdict, GithubOriginCopies, OriginCopies, discard_fix_branches, ref_exists};
use saw_act::pull_request::close_fix_pull_requests;
use saw_act::remediator::FixServices;
use saw_engine::planner::{bare_run_targets, no_repository_in};
use saw_engine::scan::LocalRun;
use saw_git::Git;
use saw_git::origin::origin_slug;
use saw_git::remote::{GithubToken, github_branches_starting};
use saw_model::fix_branch::FIX_BRANCH;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::{self, Request};
use saw_platform::sandbox::scratch::Scratch;
use saw_present::fix_report::discard_line::{DiscardDone, discard_line, kept_branch_line, no_pull_request_line};

use crate::commands::fix::{github_sign_in_found, github_sign_in_lines, open_fix_pull_requests_check, planned_repositories, repository_token};

/// The engine's run, git, a scratch folder, the environment, the targets the config names, the folder the operator stands in, and the sign-in once found.
pub struct LocalDiscard<'a> {
    pub run: &'a LocalRun<'a>,
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub environment: &'a Environment,
    pub configured: Vec<String>,
    pub working_folder: PathBuf,
    pub sign_in: OnceCell<(Option<String>, Option<String>)>,
}

/// Delete a repository's fix branches, locally and on its GitHub origin with the token given, and say what became of them.
pub fn branch_outcome(git: &Git, scratch: &Scratch, repo: &Path, home: &Path, token: Option<&str>) -> String {
    let slug = origin_slug(git, repo);
    let name = slug.clone().unwrap_or_else(|| shown_from(repo, home));
    let token = token.map(|token| GithubToken::new(token.to_string()));
    let origin = slug.as_deref().map(|slug| GithubOriginCopies { git, scratch, repo, slug, token: token.as_ref() });
    let done = discard_fix_branches(git, repo, origin.as_ref().map(|origin| origin as &dyn OriginCopies));
    if done.kept_a_local_branch() {
        return kept_branch_line(&name, &done.deleted, &done.failed);
    }
    discard_line(&name, &DiscardDone { deleted: &done.deleted, failed: &done.failed, origin_unchecked: done.origin_unchecked, never_pushed: done.never_pushed })
}

/// Close the open pull requests a repository's fix branches head on its GitHub origin, and say what became of them.
pub fn pull_request_outcome(git: &Git, repo: &Path, home: &Path, token: Option<&str>) -> Result<String, String> {
    let Some(slug) = origin_slug(git, repo) else { return Ok(no_pull_request_line(&shown_from(repo, home))) };
    let github_token = token.map(|token| GithubToken::new(token.to_string()));
    let heads = github_branches_starting(git, &slug, FIX_BRANCH, github_token.as_ref());
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    Ok(close_fix_pull_requests(&transport, &slug, heads.as_deref(), token))
}

/// Write a folder with the home written `~`.
fn shown_from(repo: &Path, home: &Path) -> String {
    repo.display().to_string().replace(&home.display().to_string(), "~")
}

impl LocalDiscard<'_> {
    /// The token that reaches a repository's GitHub origin, the sign-in looked up once and quietly.
    fn origin_token(&self, repo: &Path) -> Option<String> {
        let slug = origin_slug(self.git, repo)?;
        let (token, source) = self.sign_in.get_or_init(|| github_sign_in_found(self.environment, false));
        repository_token(token.as_deref(), source.as_deref(), Some(&slug), self.environment).0
    }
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

    fn discard_branch(&self, repo: &Path) -> Result<String, String> {
        Ok(branch_outcome(self.git, self.scratch, repo, &self.run.home, self.origin_token(repo).as_deref()))
    }

    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<String, String> {
        pull_request_outcome(self.git, repo, &self.run.home, token)
    }
}
