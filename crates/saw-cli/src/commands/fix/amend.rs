//! `saw fix amend`: the options it refuses, the local or GitHub repositories it amends and how the run closes.

use std::io;
use std::path::Path;

use saw_act::amend::{AmendReads, GithubReach, amend_repository};
use saw_act::fix::FixVerdict;
use saw_act::remediator::{AmendResult, AmendServices, FixOutcome, FixServices, FixStatus, Progress, amend_local, amend_outcome, amend_remote_refusal, fix_status, fix_tally, review, run_fix_sweep, shown_from_home};
use saw_platform::env::process_environment;
use saw_platform::network::github::sign_in::{GH_TIME_LIMIT, GITHUB_HOST, TokenSource, gh_token};
use saw_platform::network::{self, Request};
use saw_platform::programs::SystemAsker;
use saw_engine::planner::no_repository_in;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_present::fix_report::amend_line::render_amend_line;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;

use super::pull_request::replace_infected_commits_check;
use super::amend_reads::{EngineCommittedFiles, EngineVersions};
use super::services::{ErrorLines, LocalFix};
use crate::arguments::Parsed;
use crate::commands::remote_sweep::{SweepReach, repositories_word};
use crate::commands::remote_targets::{LIST_NAME, LIST_UNREAD, NamedOnLine, remote_scope, slugs_of};
use crate::commands::scan::github_sign_in;

const REFUSED: u8 = 2;
const NEEDS_REVIEW: u8 = 1;

/// Why `saw fix amend` refuses the options it was given, None when it takes them.
pub fn amend_option_refusal(parsed: &Parsed) -> Option<&'static str> {
    if parsed.flag("pr") {
        Some("saw fix amend does not open a pull request")
    } else if !parsed.list("branch").is_empty() {
        Some("saw fix amend does not take --branch")
    } else if parsed.flag("json") {
        Some("saw fix amend does not take --json")
    } else if parsed.text("progress") == Some("jsonl") {
        Some("saw fix amend does not take --progress")
    } else if !parsed.list("user").is_empty() || !parsed.list("org").is_empty() {
        Some("saw fix amend does not take --user or --org; name each repository with --remote owner/name")
    } else {
        None
    }
}

/// The run's start written as its header shows it.
pub fn amend_header(now: &Now) -> String {
    format!("Security amend — {}", saw_utils::local_time::iso_text(now))
}

/// Amend the named local or GitHub repositories, else the one the operator stands in, giving the run's status.
pub fn amend_named(services: &LocalFix<'_, '_>, lines: &ErrorLines, named: &[SurrogateText], remote: bool, host_note: &str, now: Now) -> u8 {
    let outcomes = if remote {
        let slugs = slugs_of(named);
        if let Some(refusal) = amend_remote_refusal(&slugs) {
            eprintln!("{refusal}");
            return REFUSED;
        }
        amend_remote(services, lines, &slugs, now)
    } else {
        amend_local(services, lines, named, true)
    };
    if outcomes.is_empty() {
        return REFUSED;
    }
    eprintln!("{}", fix_tally(&outcomes));
    eprintln!("{host_note}");
    if fix_status(&outcomes) == FixStatus::Incomplete { NEEDS_REVIEW } else { 0 }
}

/// Clone each named GitHub repository whole and amend the clone, one outcome each, in order.
fn amend_remote(services: &LocalFix<'_, '_>, lines: &ErrorLines, slugs: &[String], now: Now) -> Vec<FixOutcome<FixVerdict>> {
    let environment = services.parts.environment;
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let sign_in = github_sign_in(environment, &transport, now);
    let reach = SweepReach { fetch: &transport, git: services.session.git(), scratch: services.session.scratch(), environment, accounts: services.policy.github_accounts(), sign_in };
    let named = NamedOnLine { slugs, users: &[], orgs: &[] };
    let refusal = |token: Option<&str>| replace_infected_commits_check(token, environment);
    let Ok(Some(targets)) = reach.targets_checked(&named, &mut io::stderr(), &refusal) else { return Vec::new() };
    let count = targets.slugs.len();
    eprintln!("Sweeping {count} GitHub {} ({})…", repositories_word(count), remote_scope(&named, reach.accounts));
    let operator_context = services.enclosing_repo_root();
    let identity_fallback = if targets.source.as_deref() == Some(TokenSource::GithubApp.as_str()) { services.identity_fallback() } else { None };
    let make_outcome = |index: usize, _spin: bool| {
        let slug = &targets.slugs[index];
        let (token, refusal) = reach.acting_token(&targets, slug);
        if let Some(refusal) = refusal {
            return review(format!("{slug}: {refusal}"), slug);
        }
        let Ok(folder) = reach.scratch.new_dir("a clone", None) else { return review(format!("{slug}: clone failed (check token access)"), slug) };
        let clone = folder.join("repo");
        let outcome = if reach.cloner(token.as_deref()).clone_whole_into(slug, &clone) {
            let github = GithubReach { fetch: &transport, identity_fallback: identity_fallback.as_deref() };
            amend_outcome(|| Ok::<_, String>(AmendLine(amended(services, &clone, slug, token.as_deref(), &github, Some(&operator_context), false))), slug)
        } else {
            review(format!("{slug}: clone failed (check token access)"), slug)
        };
        let why = reach.scratch.release_path(&folder);
        if !why.is_empty() {
            eprintln!("saw: left behind the clone at {}: {why}", folder.display());
        }
        outcome
    };
    lines.start(count);
    let mut outcomes = run_fix_sweep(&targets.slugs, &make_outcome, lines);
    if !targets.complete {
        eprintln!("{LIST_UNREAD}");
        outcomes.push(review(LIST_UNREAD.to_string(), LIST_NAME));
    }
    outcomes
}

/// One repository's amend, reading stored versions and committed files through the engine's scans.
fn amended(services: &LocalFix<'_, '_>, repo: &Path, display: &str, token: Option<&str>, github: &GithubReach<'_>, operator_context: Option<&Path>, operator_checkout: bool) -> AmendOutcome {
    let versions = EngineVersions { session: services.session, policy: services.policy };
    let committed = EngineCommittedFiles { run: services.run };
    let reads = AmendReads { signatures: services.policy.signatures(), versions: &versions, committed: &committed, operator_context };
    amend_repository(services.parts, repo, display, token, github, &reads, operator_checkout, operator_checkout)
}

/// One repository's amend as its outcome line renders it.
pub struct AmendLine(AmendOutcome);

impl AmendResult for AmendLine {
    fn needs_review(&self) -> bool {
        self.0.needs_review()
    }

    fn line(&self) -> String {
        render_amend_line(&self.0)
    }
}

impl AmendServices for LocalFix<'_, '_> {
    type Amended = AmendLine;

    fn amend_preflight(&self, token: Option<&str>) -> Option<String> {
        replace_infected_commits_check(token, self.parts.environment)
    }

    fn no_repository_to_amend(&self, patterns: &[SurrogateText]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw fix amend")
    }

    fn display(&self, repo: &Path) -> String {
        shown_from_home(repo, &self.run.home)
    }

    fn identity_fallback(&self) -> Option<String> {
        gh_token(self.parts.environment, &SystemAsker { timeout: GH_TIME_LIMIT }, GITHUB_HOST)
    }

    fn amend_repository(&self, repo: &Path, display: &str, token: Option<&str>, identity_fallback: Option<&str>, ask: bool) -> Result<AmendLine, String> {
        let entries = process_environment();
        let transport = |request: &Request| network::fetch(request, &entries);
        let github = GithubReach { fetch: &transport, identity_fallback };
        let versions = EngineVersions { session: self.session, policy: self.policy };
        let committed = EngineCommittedFiles { run: self.run };
        let reads = AmendReads { signatures: self.policy.signatures(), versions: &versions, committed: &committed, operator_context: None };
        Ok(AmendLine(amend_repository(self.parts, repo, display, token, &github, &reads, true, ask)))
    }
}
