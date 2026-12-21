//! `saw fix amend`: the options it refuses, the repositories it amends and how the run closes.

use std::path::Path;

use saw_act::amend::{GithubReach, amend_operator_checkout};
use saw_platform::env::process_environment;
use saw_platform::network::{self, Request};
use saw_act::remediator::{AmendResult, AmendServices, FixStatus, amend_local, amend_remote_refusal, fix_status, fix_tally, shown_from_home};
use saw_engine::planner::no_repository_in;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_present::fix_report::amend_line::render_amend_line;
use saw_utils::local_time::Now;

use super::pull_request::replace_infected_commits_check;
use super::services::{ErrorLines, LocalFix};
use crate::arguments::Parsed;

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

/// Amend the named repositories, else the one the operator stands in, giving the run's status, or None for the remote form.
pub fn amend_named(services: &LocalFix<'_>, named: &[String], remote: bool, host_note: &str) -> Option<u8> {
    if remote {
        if let Some(refusal) = amend_remote_refusal(named) {
            eprintln!("{refusal}");
            return Some(REFUSED);
        }
        return None;
    }
    let outcomes = amend_local(services, &ErrorLines, named, true);
    if outcomes.is_empty() {
        return Some(REFUSED);
    }
    eprintln!("{}", fix_tally(&outcomes));
    eprintln!("{host_note}");
    Some(if fix_status(&outcomes) == FixStatus::Incomplete { NEEDS_REVIEW } else { 0 })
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

impl AmendServices for LocalFix<'_> {
    type Amended = AmendLine;

    fn amend_preflight(&self, token: Option<&str>) -> Option<String> {
        replace_infected_commits_check(token, self.parts.environment)
    }

    fn no_repository_to_amend(&self, patterns: &[String]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw fix amend")
    }

    fn display(&self, repo: &Path) -> String {
        shown_from_home(repo, &self.run.home)
    }

    fn amend_repository(&self, repo: &Path, display: &str, token: Option<&str>, _ask: bool) -> Result<AmendLine, String> {
        let entries = process_environment();
        let transport = |request: &Request| network::fetch(request, &entries);
        let github = GithubReach { fetch: &transport, identity_fallback: None };
        amend_operator_checkout(self.parts, repo, display, token, &github).map(AmendLine)
    }
}
