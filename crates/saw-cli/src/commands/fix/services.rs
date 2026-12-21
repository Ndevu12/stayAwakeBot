//! What a local `saw fix` is given: the engine's scan and planner, git, and the fix built and judged for each repository.

use std::path::{Path, PathBuf};

use saw_act::fix::{Destination, FixParts, FixVerdict, build_fix, prepared_verdict, ref_exists};
use saw_act::remediator::{FixServices, Progress};
use saw_engine::planner::{TargetKind, bare_run_targets, no_repository_in};
use saw_engine::scan::LocalRun;
use saw_git::origin::origin_slug;
use saw_utils::local_time::Now;

use super::pull_request::{github_sign_in_lines, open_fix_pull_requests_check, repository_token, submitted};
use super::review_text::ReportedReview;

/// The engine's run, the policy's parts and the targets the config names.
pub struct LocalFix<'a> {
    pub run: &'a LocalRun<'a>,
    pub parts: &'a FixParts<'a>,
    pub configured: Vec<String>,
    pub working_folder: PathBuf,
}

/// Writes each line of a fix run to the error stream.
pub struct ErrorLines;

impl Progress for ErrorLines {
    fn enabled(&self) -> bool {
        false
    }

    fn line(&self, text: &str) {
        eprintln!("{text}");
    }

    fn target(&self, _label: &str, _index: usize, _of: usize) {}

    fn start(&self, _steps: usize) {}
}

impl LocalFix<'_> {
    /// Name a repository by its GitHub slug, else by its folder with the home written `~`.
    fn label(&self, repo: &Path) -> String {
        if let Some(slug) = origin_slug(self.parts.git, repo) {
            return slug;
        }
        let home = self.run.home.display().to_string();
        repo.display().to_string().replace(&home, "~")
    }

    fn prepared(&self, repo: &Path, base: Option<&str>, destination: Destination) -> FixVerdict {
        let label = if destination == Destination::NoOrigin { repo.display().to_string().replace(&self.run.home.display().to_string(), "~") } else { self.label(repo) };
        prepared_verdict(&label, repo, build_fix(self.parts, repo, base), &ReportedReview, destination)
    }
}

impl FixServices for LocalFix<'_> {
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
        let Ok(plan) = self.run.plan(patterns) else { return Vec::new() };
        let mut repos: Vec<PathBuf> = Vec::new();
        for target in plan.targets.iter().filter(|target| target.kind == TargetKind::Repository) {
            if !repos.contains(&target.root) {
                repos.push(target.root.clone());
            }
        }
        repos
    }

    fn no_repository_in(&self, patterns: &[String]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw fix")
    }

    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        github_sign_in_lines(self.parts.environment)
    }

    fn preflight(&self, token: Option<&str>) -> Option<String> {
        open_fix_pull_requests_check(token, self.parts.environment)
    }

    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        repository_token(token, source, origin_slug(self.parts.git, repo).as_deref(), self.parts.environment)
    }

    fn ref_exists(&self, repo: &Path, name: &str) -> bool {
        ref_exists(self.parts.git, repo, name)
    }

    fn attended(&self) -> bool {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }

    fn prepare_fix(&self, repo: &Path, base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<FixVerdict>, String> {
        Ok(Some(self.prepared(repo, base, Destination::Local)))
    }

    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<FixVerdict>, String> {
        if let Some(slug) = origin_slug(self.parts.git, repo) {
            return Ok(Some(submitted(self.parts, repo, &slug, token, base)));
        }
        Ok(Some(self.prepared(repo, base, Destination::NoOrigin)))
    }

    fn discard_branch(&self, _repo: &Path) -> Result<String, String> {
        Err("saw discard is not yet available in this build".to_string())
    }

    fn discard_pr(&self, _repo: &Path, _token: Option<&str>) -> Result<String, String> {
        Err("saw discard is not yet available in this build".to_string())
    }
}

/// The run's start written as its header shows it.
pub fn header(now: &Now) -> String {
    format!("Security fix — {}", saw_utils::local_time::iso_text(now))
}
