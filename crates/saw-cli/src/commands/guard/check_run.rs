//! Runs `saw guard check`: grades the gate of each local or GitHub repository the line names and
//! counts them, failing under `--fail` when any gate is not healthy.

use std::io::{self, Write};
use std::path::PathBuf;

use saw_domains::gate::{check_local, check_remote, latest_saw_guard, GateReading};
use saw_model::gate::GuardStatus;
use saw_platform::network::github::sign_in::TokenSource;
use saw_present::guard_output::{check_board_tag, check_summary, plural, render_status, RELEASE_UNREAD};
use saw_ui::live_output::Typewriter;

use super::run::{sweep_shape, GuardRun, REFUSED, UNHEALTHY};
use super::sweep::{swept, Operation, SweepStreams};
use super::targets::{local_targets, policy_of, remote_asked, remote_targets, signed_in, slugs_valid, Targets};
use crate::arguments::Parsed;
use crate::commands::hook::show_status::account_git;
use crate::commands::remote_targets::{Resolved, LIST_UNREAD};

/// A status for a check that stopped, with why.
fn failed(why: String) -> GuardStatus {
    GuardStatus::failed(format!("check failed \u{2014} {why}"))
}

/// Run `saw guard check`, giving the exit status.
pub(super) fn checked(parsed: &Parsed, needs: &GuardRun<'_>, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let Some(policy) = policy_of(parsed, needs, err)? else { return Ok(REFUSED) };
    let shape = sweep_shape(parsed, needs, "Checking", needs.output_is_terminal);
    let (live, colour) = (shape.live, shape.colour);
    let branch = parsed.text("branch").unwrap_or("main").to_string();
    let render = |status: &GuardStatus| render_status(status, colour);
    let tag = |status: &GuardStatus| check_board_tag(status).0;
    let dead = |_: &str, why: String| failed(why);
    let mut streams = SweepStreams { report: out, err: Some(err) };
    let (statuses, latest, listed_all) = if remote_asked(parsed) {
        if !slugs_valid(parsed, streams.report)? {
            return Ok(REFUSED);
        }
        let sign_in = signed_in(needs, streams.errors())?;
        let Resolved { slugs, complete } = match remote_targets(parsed, &policy, &sign_in, needs.transport, &mut streams)? {
            Targets::Remote(resolved) => resolved,
            Targets::Stopped(code) => return Ok(code),
            _ => return Ok(0),
        };
        let (token, source) = (sign_in.token.as_deref(), sign_in.source.map(TokenSource::as_str));
        let latest = latest_saw_guard(needs.transport, token);
        Typewriter::new(&mut *streams.report, live).line(&format!("Checking {} GitHub {}\u{2026}", slugs.len(), plural(slugs.len())))?;
        let work = |slug: &String| {
            let (acting, refusal) = (needs.acting_token)(token, source, Some(slug));
            if let Some(refusal) = refusal {
                return (GuardStatus::failed(refusal), Vec::new());
            }
            let reading = GateReading { fetch: needs.transport, token: acting.as_deref(), latest: &latest };
            (check_remote(slug, &branch, reading).unwrap_or_else(failed), Vec::new())
        };
        let operation = Operation { items: &slugs, labels: &slugs, work: &work, dead: &dead, render: &render, tag: &tag };
        (swept(&operation, shape, &mut streams)?, latest, complete)
    } else {
        let git = account_git(needs.environment)?;
        let (repos, labels): (Vec<PathBuf>, Vec<String>) = match local_targets(parsed, needs, &policy, &git, "check", &mut streams)? {
            Targets::Local(repos, labels) => (repos, labels),
            Targets::Stopped(code) => return Ok(code),
            _ => return Ok(0),
        };
        let sign_in = signed_in(needs, streams.errors())?;
        let token = sign_in.token.as_deref();
        let latest = latest_saw_guard(needs.transport, token);
        Typewriter::new(&mut *streams.report, live).line(&format!("Checking {} local {}\u{2026}", repos.len(), plural(repos.len())))?;
        let work = |repo: &PathBuf| {
            let reading = GateReading { fetch: needs.transport, token, latest: &latest };
            (check_local(repo, reading).unwrap_or_else(failed), Vec::new())
        };
        let operation = Operation { items: &repos, labels: &labels, work: &work, dead: &dead, render: &render, tag: &tag };
        (swept(&operation, shape, &mut streams)?, latest, true)
    };
    let mut closing = Typewriter::new(&mut *streams.report, live);
    closing.line(&check_summary(&statuses))?;
    if latest.unread() && statuses.iter().any(GuardStatus::not_compared) {
        closing.line(RELEASE_UNREAD)?;
    }
    if !listed_all {
        closing.line(LIST_UNREAD)?;
    }
    let unhealthy = !listed_all || statuses.iter().any(|status| !status.healthy());
    Ok(if parsed.flag("fail") && unhealthy { UNHEALTHY } else { 0 })
}
