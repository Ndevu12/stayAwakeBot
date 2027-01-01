//! `saw fix amend`: the options it refuses, the local or GitHub repositories it amends and how the run closes.

use std::io;
use std::path::Path;

use saw_act::amend::{AmendReads, GithubReach, amend_repository};
use saw_act::fix::{FixParts, FixVerdict};
use saw_act::remediator::{AmendResult, AmendServices, FixOutcome, FixServices, FixStatus, Progress, amend_local, amend_outcome, amend_remote_refusal, fix_status, fix_tally, review, run_fix_sweep, shown_from_home};
use saw_platform::env::process_environment;
use saw_platform::network::github::sign_in::{GH_TIME_LIMIT, GITHUB_HOST, TokenSource, gh_token};
use saw_platform::network::{self, Request};
use saw_platform::programs::SystemAsker;
use saw_engine::planner::no_repository_in;
use saw_engine::policy::{JudgedRepository, Policy};
use saw_engine::scan::{LocalRun, ScanSession};
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_present::fix_report::amend_line::render_amend_line;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;

use super::pull_request::replace_infected_commits_check;
use super::amend_reads::{EngineCommittedFiles, EngineVersions};
use super::remote::RemoteFixWorkers;
use super::services::{ErrorLines, LocalFix, in_a_step};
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
pub fn amend_named(services: &LocalFix<'_, '_>, lines: &ErrorLines<'_, '_>, named: &[SurrogateText], remote: bool, host_note: &str, now: Now) -> u8 {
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
    lines.line(&fix_tally(&outcomes).to_string());
    lines.line(host_note);
    if fix_status(&outcomes) == FixStatus::Incomplete { NEEDS_REVIEW } else { 0 }
}

/// Clone each named GitHub repository whole and amend the clone, one outcome each, in order.
fn amend_remote(services: &LocalFix<'_, '_>, lines: &ErrorLines<'_, '_>, slugs: &[String], now: Now) -> Vec<FixOutcome<FixVerdict>> {
    let environment = services.parts.environment;
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let sign_in = github_sign_in(environment, &transport, now);
    let reach = SweepReach { fetch: &transport, git: services.session.git(), scratch: services.session.scratch(), environment, accounts: services.policy.github_accounts(), sign_in };
    let named = NamedOnLine { slugs, users: &[], orgs: &[] };
    let refusal = |token: Option<&str>| replace_infected_commits_check(token, environment);
    let Ok(Some(targets)) = reach.targets_checked(&named, &mut io::stderr(), &refusal) else { return Vec::new() };
    let count = targets.slugs.len();
    lines.line(&format!("Sweeping {count} GitHub {} ({})…", repositories_word(count), remote_scope(&named, reach.accounts)));
    let _ = services.workers_build_from.say_config_left_out(&targets.slugs, &mut io::stderr());
    let operator_context = services.enclosing_repo_root();
    let identity_fallback = if targets.source.as_deref() == Some(TokenSource::GithubApp.as_str()) { services.identity_fallback() } else { None };
    let make_outcome = |index: usize, spin: bool| {
        let slug = &targets.slugs[index];
        let (token, refusal) = reach.acting_token(&targets, slug);
        if let Some(refusal) = refusal {
            return review(format!("{slug}: {refusal}"), slug);
        }
        let Ok(folder) = reach.scratch.new_dir("a clone", None) else { return review(format!("{slug}: clone failed (check token access)"), slug) };
        let clone = folder.join("repo");
        let cloner = reach.cloner(token.as_deref());
        let cloned = in_a_step(&|label, work| lines.step(label, spin, work), &format!("cloning {slug}…"), || cloner.clone_whole_into(slug, &clone));
        let outcome = if cloned {
            let github = GithubReach { fetch: &transport, identity_fallback: identity_fallback.as_deref() };
            let amending = Amending { judged: JudgedRepository::OnGithub(slug), repo: &clone, display: slug, token: token.as_deref(), github: &github, operator_context: Some(&operator_context), operator_checkout: false, ask: false };
            amend_outcome(|| amended(services, &amending).map(AmendLine), slug)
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

/// What one repository's amend is told: where it is, its name and sign-in, and whether it is the operator's own checkout.
struct Amending<'a> {
    judged: JudgedRepository<'a>,
    repo: &'a Path,
    display: &'a str,
    token: Option<&'a str>,
    github: &'a GithubReach<'a>,
    operator_context: Option<&'a Path>,
    operator_checkout: bool,
    ask: bool,
}

/// One repository's amend, reading stored versions and committed files through the engine's scans. One that holds the
/// installed config is read under saw's own policy.
fn amended(services: &LocalFix<'_, '_>, amending: &Amending<'_>) -> Result<AmendOutcome, String> {
    let Amending { repo, display, token, github, operator_context, operator_checkout, ask, .. } = *amending;
    let act = |session: &ScanSession, policy: &Policy, run: &LocalRun<'_>, parts: &FixParts<'_>| {
        let (versions, committed) = (EngineVersions { session, policy }, EngineCommittedFiles { run });
        let reads = AmendReads { signatures: policy.signatures(), versions: &versions, committed: &committed, operator_context };
        amend_repository(parts, repo, display, token, github, &reads, operator_checkout, ask)
    };
    let from = &services.workers_build_from;
    let Some(own) = from.own_worker(amending.judged)? else { return Ok(act(services.session, services.policy, services.run, services.parts)) };
    let run = own.session.local_run(&own.policy, false);
    own.with_parts_asking(from, services.parts.resolver, |parts| act(&own.session, &own.policy, &run, parts))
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
        self.say_config_left_out(&[repo.to_path_buf()]);
        let amending = Amending { judged: JudgedRepository::Around(repo), repo, display, token, github: &github, operator_context: None, operator_checkout: true, ask };
        amended(self, &amending).map(AmendLine)
    }
}
