//! Runs `saw guard drift`: checks each local or GitHub repository's gate and keeps its tracking
//! issue in step, printing every outcome as JSON when asked.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::gate::{check_local, check_remote, drift_one, latest_saw_guard, GateReading, IssueTracker, LatestSawGuard};
use saw_git::origin::origin_slug;
use saw_git::Git;
use saw_model::gate::{DriftOutcome, DriftState, GuardStatus};
use saw_platform::env::Environment;
use saw_platform::network::github::sign_in::no_credential_hint;
use saw_present::guard_output::{drift_board_tag, drift_document, drift_summary, plural, render_drift, RELEASE_UNREAD};
use saw_ui::live_output::Typewriter;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::run::{sweep_shape, GuardRun, SharedFetch, NOT_PORTED, REFUSED};
use super::sweep::{swept, Done, Operation, SweepStreams};
use super::targets::{app_refused, local_targets, policy_of, remote_asked, remote_targets, signed_in, slugs_valid, Targets};
use crate::arguments::Parsed;
use crate::commands::hook::show_status::account_git;
use crate::commands::remote_targets::{Resolved, LIST_UNREAD};

/// What every repository's drift check reads with: the run, the base token and the latest release.
struct Drifting<'a> {
    environment: &'a Environment,
    transport: SharedFetch<'a>,
    token: Option<&'a str>,
    latest: &'a LatestSawGuard,
}

impl Drifting<'_> {
    /// Check a repository's gate and keep its tracking issue in step, given how to check it, the
    /// name it is reported by and its `owner/name`.
    fn drifted(&self, check: impl FnOnce(GateReading<'_>) -> Result<GuardStatus, String>, failed_as: &str, target: &str, repository: Option<(String, String)>) -> Done<DriftOutcome> {
        let token = self.token.map(String::from).or_else(|| self.environment.github_token());
        let reading = GateReading { fetch: self.transport, token: token.as_deref(), latest: self.latest };
        let status = match check(reading) {
            Ok(status) => status,
            Err(why) => return (DriftOutcome::untouched(failed_as, DriftState::Error, &format!("drift check failed \u{2014} {why}")), Vec::new()),
        };
        let Some((owner, name)) = repository else { return (drift_one(&status, target, None), Vec::new()) };
        let mut tracker = IssueTracker { fetch: self.transport, token: token.as_deref(), owner: &owner, name: &name, reported: Vec::new() };
        let outcome = drift_one(&status, target, Some(&mut tracker));
        (outcome, tracker.reported)
    }
}

/// Name the GitHub repository a checkout files its issue in: the CI's repository, else its origin.
fn repository_of(environment: &Environment, git: &Git, repo: &Path) -> Option<(String, String)> {
    environment.github_slug().or_else(|| origin_slug(git, repo)?.split_once('/').map(|(owner, name)| (owner.to_string(), name.to_string())))
}

/// Print the outcomes as JSON when asked, and give the status: refused when a repository could not
/// be checked or its issue could not be changed.
fn finished(outcomes: &[DriftOutcome], json: bool, out: &mut dyn Write) -> io::Result<u8> {
    if json {
        out.write_all(drift_document(outcomes).as_bytes())?;
    }
    Ok(if outcomes.iter().any(DriftOutcome::incomplete) { REFUSED } else { 0 })
}

/// Run `saw guard drift`, giving the exit status.
pub(super) fn drifted(parsed: &Parsed, needs: &GuardRun<'_>, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let Some(policy) = policy_of(parsed, needs, err)? else { return Ok(REFUSED) };
    let json = parsed.flag("json");
    let report_is_terminal = if json { needs.error_is_terminal } else { needs.output_is_terminal };
    let shape = sweep_shape(parsed, needs, "Drift on", report_is_terminal);
    let (live, colour) = (shape.live, shape.colour);
    let (report, err_apart): (&mut (dyn Write + Send), Option<&mut (dyn Write + Send)>) = if json { (err, None) } else { (&mut *out, Some(err)) };
    let mut streams = SweepStreams { report, err: err_apart };
    let render = |outcome: &DriftOutcome| SurrogateText::from(render_drift(outcome, colour));
    let tag = |outcome: &DriftOutcome| drift_board_tag(outcome).0;
    let dead = |label: &str, why: String| DriftOutcome::untouched(label, DriftState::Error, &format!("drift check failed \u{2014} {why}"));
    let (outcomes, latest, listed_all) = if remote_asked(parsed) {
        if !slugs_valid(parsed, streams.report)? {
            return Ok(REFUSED);
        }
        let sign_in = signed_in(needs, streams.errors())?;
        let Resolved { slugs, complete } = match remote_targets(parsed, &policy, &sign_in, needs.transport, &mut streams)? {
            Targets::Remote(resolved) => resolved,
            Targets::Stopped(code) => return finished(&[], json, out).map(|_| code),
            _ => return finished(&[], json, out),
        };
        let Some(token) = sign_in.token.as_deref() else {
            Typewriter::new(&mut *streams.report, live).line(&format!("{}\n", no_credential_hint("filing pin-drift issues", needs.environment)))?;
            return Ok(REFUSED);
        };
        if app_refused(&sign_in, "drift", streams.errors())? {
            return Ok(NOT_PORTED);
        }
        let latest = latest_saw_guard(needs.transport, Some(token));
        Typewriter::new(&mut *streams.report, live).line(&format!("Checking pin drift on {} GitHub {}\u{2026}", slugs.len(), plural(slugs.len())))?;
        let drifting = Drifting { environment: needs.environment, transport: needs.transport, token: Some(token), latest: &latest };
        let work = |slug: &String| {
            let repository = slug.split_once('/').map(|(owner, name)| (owner.to_string(), name.to_string()));
            drifting.drifted(|reading| check_remote(slug, "main", reading), slug, slug, repository)
        };
        let operation = Operation { items: &slugs, labels: &slugs, work: &work, dead: &dead, render: &render, tag: &tag };
        (swept(&operation, shape, &mut streams)?, latest, complete)
    } else {
        let git = account_git(needs.environment)?;
        let (repos, labels): (Vec<PathBuf>, Vec<String>) = match local_targets(parsed, needs, &policy, &git, "drift", &mut streams)? {
            Targets::Local(repos, labels) => (repos, labels),
            Targets::Stopped(code) => return Ok(code),
            _ => return finished(&[], json, out),
        };
        let sign_in = signed_in(needs, streams.errors())?;
        if app_refused(&sign_in, "drift", streams.errors())? {
            return Ok(NOT_PORTED);
        }
        let token = sign_in.token.as_deref();
        let latest = latest_saw_guard(needs.transport, token);
        Typewriter::new(&mut *streams.report, live).line(&format!("Checking pin drift on {} local {}\u{2026}", repos.len(), plural(repos.len())))?;
        let drifting = Drifting { environment: needs.environment, transport: needs.transport, token, latest: &latest };
        let (git, environment): (&Git, _) = (&git, needs.environment);
        let work = |repo: &PathBuf| {
            let repository = repository_of(environment, git, repo);
            let target = match &repository {
                Some((owner, name)) => format!("{owner}/{name}"),
                None => repo.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
            };
            drifting.drifted(|reading| check_local(repo, reading), &repo.to_string_lossy(), &target, repository)
        };
        let operation = Operation { items: &repos, labels: &labels, work: &work, dead: &dead, render: &render, tag: &tag };
        (swept(&operation, shape, &mut streams)?, latest, true)
    };
    let mut closing = Typewriter::new(&mut *streams.report, live);
    closing.line(&drift_summary(&outcomes))?;
    if latest.unread() && outcomes.iter().any(|outcome| outcome.not_compared.is_some()) {
        closing.line(RELEASE_UNREAD)?;
    }
    if !listed_all {
        closing.line(LIST_UNREAD)?;
    }
    let status = finished(&outcomes, json, out)?;
    Ok(if listed_all { status } else { REFUSED })
}
