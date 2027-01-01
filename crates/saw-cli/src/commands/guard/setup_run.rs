//! Runs `saw guard setup`: installs or updates the gate of each local or GitHub repository the line
//! names, in the working tree or by pull request, and counts what it did.

use std::io::{self, Write};
use std::path::PathBuf;

use saw_domains::gate::{resolve_pin, Unresolved};
use saw_git::naming::is_branch_name;
use saw_model::gate::SetupResult;
use saw_model::identity::intents::Intent;
use saw_platform::network::github::sign_in::{no_credential_hint, SignIn};
use saw_platform::workers::resolve_jobs;
use saw_present::guard_output::{plural, render_setup, setup_board_tag, setup_incomplete, setup_summary};
use saw_ui::live_output::{Typewriter, show_spinner_while};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{code, plain, PLAIN_LIMIT};

use super::run::{sweep_shape, GuardRun, REFUSED, UNHEALTHY};
use super::setup_one::SettingUp;
use super::sweep::{swept, Operation, SweepShape, SweepStreams};
use super::targets::{listed_repositories, local_targets, policy_of, remote_asked, signed_in, slugs_valid, some_of, Targets};
use crate::arguments::Parsed;
use crate::commands::auth::session::refusal_of;
use crate::commands::hook::show_status::account_git;
use crate::commands::remote_sweep::in_a_clone;
use crate::commands::remote_targets::LIST_UNREAD;

const NO_RELEASE: &str = "couldn't resolve the latest SAW Guard release (offline? pass --ref <sha|tag>)";
const SCANNER_UNREAD: &str = "couldn't read which saw this SAW Guard release installs. Check your connection, then run this again.";

/// The repositories a run sets up.
enum Repositories {
    Local(Vec<PathBuf>, Vec<String>),
    OnGithub(Vec<String>),
}

/// Run `saw guard setup`, giving the exit status.
pub(super) fn set_up(parsed: &Parsed, needs: &GuardRun<'_>, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let Some(policy) = policy_of(parsed, needs, err)? else { return Ok(REFUSED) };
    let shape = sweep_shape(parsed, needs, "Setting up", needs.output_is_terminal);
    let live = shape.live;
    let mut streams = SweepStreams { report: out, err: Some(err) };
    let git = account_git(needs.environment)?;
    let named_ref = parsed.text("ref").filter(|named| !named.is_empty());
    if let Some(name) = parsed.list("branch").iter().find(|name| !is_branch_name(name)) {
        writeln!(streams.report, "error: {} is not a branch name git takes; correct it after -b", code(&SurrogateText::from(name.as_str()), PLAIN_LIMIT))?;
        return Ok(REFUSED);
    }
    let mut listed_all = true;
    let (repositories, sign_in) = if remote_asked(parsed) {
        if !slugs_valid(parsed, streams.report)? {
            return Ok(REFUSED);
        }
        let sign_in = signed_in(needs, streams.errors())?;
        let listed = listed_repositories(parsed, &policy, &sign_in, needs.transport, streams.errors())?;
        if let Some(refusal) = remote_refusal(&sign_in, needs) {
            Typewriter::new(&mut *streams.report, live).line(&refusal)?;
            return Ok(REFUSED);
        }
        let listed = match some_of(listed, &mut streams)? {
            Targets::Remote(listed) => listed,
            Targets::Stopped(code) => return Ok(code),
            _ => return Ok(0),
        };
        listed_all = listed.complete;
        (Repositories::OnGithub(listed.slugs), sign_in)
    } else {
        let (repos, labels) = match local_targets(parsed, needs, &policy, &git, "setup", &mut streams)? {
            Targets::Local(repos, labels) => (repos, labels),
            Targets::Stopped(code) => return Ok(code),
            _ => return Ok(0),
        };
        let needs_sign_in = parsed.flag("pr") || named_ref.is_none();
        let sign_in = if needs_sign_in { signed_in(needs, streams.errors())? } else { SignIn { token: None, source: None, reported: Vec::new() } };
        (Repositories::Local(repos, labels), sign_in)
    };
    let token = sign_in.token.as_deref();
    let pin = match resolve_pin(needs.transport, token, named_ref) {
        Ok(pin) => pin,
        Err(unresolved) => {
            Typewriter::new(&mut *streams.report, live).line(&said(&unresolved))?;
            return Ok(REFUSED);
        }
    };
    let (count, kind) = match &repositories {
        Repositories::Local(repos, _) => (repos.len(), "local"),
        Repositories::OnGithub(slugs) => (slugs.len(), "GitHub"),
    };
    let by_pull_request = kind == "GitHub" || parsed.flag("pr");
    let setting = SettingUp {
        environment: needs.environment,
        git: &git,
        scratch: git.scratch(),
        transport: needs.transport,
        sign_in: &sign_in,
        pin: &pin,
        branches: parsed.list("branch"),
        by_pull_request,
        dry_run: parsed.flag("dry_run"),
        spin: live && resolve_jobs(shape.jobs, count) <= 1,
    };
    Typewriter::new(&mut *streams.report, live).line(&format!("Setting up {count} {kind} {}…", plural(count)))?;
    let results = each_set_up(&repositories, &setting, needs, shape, &mut streams)?;
    let mut closing = Typewriter::new(&mut *streams.report, live);
    closing.line(&setup_summary(&results, by_pull_request))?;
    if !listed_all {
        closing.line(LIST_UNREAD)?;
        return Ok(REFUSED);
    }
    Ok(if results.iter().any(setup_incomplete) { UNHEALTHY } else { 0 })
}

/// Say why no SAW Guard release was resolved, and what to do.
fn said(unresolved: &Unresolved) -> String {
    match unresolved {
        Unresolved::NotFound => NO_RELEASE.to_string(),
        Unresolved::NoSuchRelease(release) => format!("SAW Guard has no release {}. Check the name, or leave --ref out to use the latest.", plain(&SurrogateText::from(release.as_str()), PLAIN_LIMIT)),
        Unresolved::NamedUnanswered(release) => format!("couldn't read SAW Guard release {} from GitHub. Check your connection, then run this again.", plain(&SurrogateText::from(release.as_str()), PLAIN_LIMIT)),
        Unresolved::ScannerUnread => SCANNER_UNREAD.to_string(),
        Unresolved::WithoutLock(release) => format!("SAW Guard {} has no hash lock for saw, which this gate needs. Name v0.3.0 or newer with --ref, or leave --ref out.", plain(&SurrogateText::from(release.as_str()), PLAIN_LIMIT)),
    }
}

/// Say why no GitHub repository can be set up with a sign-in, or nothing when they may be.
fn remote_refusal(sign_in: &SignIn, needs: &GuardRun<'_>) -> Option<String> {
    if sign_in.token.is_none() {
        return Some(format!("{}\n", no_credential_hint("cloning and opening guard PRs", needs.environment)));
    }
    refusal_of(Intent::OpenGuardPr, sign_in, None, needs.transport, needs.environment)
}

/// Set up every repository, each with the token that reaches it, showing each result on completion.
fn each_set_up(repositories: &Repositories, setting: &SettingUp<'_>, needs: &GuardRun<'_>, shape: SweepShape, streams: &mut SweepStreams<'_>) -> io::Result<Vec<SetupResult>> {
    let (token, source) = (setting.sign_in.token.as_deref(), setting.sign_in.source.map(|source| source.as_str()));
    let acting_token = needs.acting_token;
    let colour = shape.colour;
    let render = |result: &SetupResult| render_setup(result, colour);
    let tag = |result: &SetupResult| setup_board_tag(result).0;
    let dead = |label: &str, why: String| SetupResult::failed(format!("{label}: setup failed — {why}"));
    match repositories {
        Repositories::Local(repos, labels) => {
            let numbered: Vec<usize> = (0..repos.len()).collect();
            let work = |at: &usize| {
                let repo = &repos[*at];
                let (token, refusal) = if setting.by_pull_request {
                    acting_token(token, source, saw_git::origin::origin_slug(setting.git, repo).as_deref())
                } else {
                    (token.map(String::from), None)
                };
                let result = match refusal {
                    Some(why) => SetupResult::failed(format!("{}: {why}", labels[*at])),
                    None => setting.set_up(repo, token.as_deref()),
                };
                (result, Vec::new())
            };
            swept(&Operation { items: &numbered, labels, work: &work, dead: &dead, render: &render, tag: &tag }, shape, streams)
        }
        Repositories::OnGithub(slugs) => {
            let work = |slug: &String| {
                let (token, refusal) = acting_token(token, source, Some(slug));
                let result = match refusal {
                    Some(why) => SetupResult::failed(format!("{slug}: {why}")),
                    None => in_a_clone(slug, token.as_deref(), setting.git, setting.scratch, &|label, work| show_spinner_while(label, &mut std::io::stderr(), setting.spin, work), |clone| setting.set_up(clone, token.as_deref()))
                        .unwrap_or_else(|| SetupResult::failed(format!("{slug}: clone failed (check token access)"))),
                };
                (result, Vec::new())
            };
            swept(&Operation { items: slugs, labels: slugs, work: &work, dead: &dead, render: &render, tag: &tag }, shape, streams)
        }
    }
}
