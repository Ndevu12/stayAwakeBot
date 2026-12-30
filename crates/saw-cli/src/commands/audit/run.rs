//! Runs `saw audit`: every host check in order under a spinner, then the report or the document,
//! and the exit status the rotation verdict and the checks that did not answer give.

use std::io::{self, Write};
use std::path::PathBuf;

use saw_domains::host::audit::report::audit_report;
use saw_domains::host::audit::{audit_ending, run_check, AuditEnding, AuditSession, BranchToCheck, HostAudit};
use saw_domains::host::document::{as_a_sentence, as_document};
use saw_domains::host::coverage::storage::UnexaminedStorage;
use saw_domains::host::live_processes::live_process_scope_note;
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_domains::host::models::HygieneIssue;
use saw_engine::policy::{resolve, Policy, PolicyRequest, Switches};
use saw_platform::env::Environment;
use saw_platform::network::github::sign_in::{no_credential_hint, SignIn};
use saw_platform::network::Fetch;
use saw_platform::processes::snapshot;
use saw_platform::programs::Runner;
use saw_platform::terminal::{columns, supports_color};
use saw_present::advisory_database::did_not_complete;
use saw_present::audit_report::render_audit_report;
use saw_present::live_output::{environment_asked, show_status_while};
use saw_present::progress_events::{covering, ProgressEvents, StepAt};
use saw_ui::live_output::{live_output_on, LiveOutputAsked, SharedStream, Typewriter};
use saw_utils::json::writing::{to_string, Style};
use saw_utils::local_time::Now;
use saw_utils::safe_text::{plain, PLAIN_LIMIT};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::arguments::Parsed;

const ISSUES_FOUND: u8 = 1;
const INCOMPLETE: u8 = 2;
const ROTATION_UNSAFE: u8 = 3;
const DID_NOT_RUN: u8 = 4;

/// What a `saw audit` run needs from the program that starts it.
pub struct AuditRun<'a> {
    /// The environment the run reads the home folder and saw's folders from.
    pub environment: &'a Environment,
    /// The moment the run starts, which the advisory database's age is counted to.
    pub now: Now,
    pub output_is_terminal: bool,
    pub error_is_terminal: bool,
    /// Sends each request the branch-protection check makes.
    pub transport: Fetch<'a>,
    /// Finds the GitHub sign-in `--repo` reads with.
    pub sign_in: &'a dyn Fn() -> SignIn,
    /// Asks the service manager whether the watcher runs.
    pub runner: &'a dyn Runner,
    /// The time now, in seconds.
    pub clock: &'a dyn Fn() -> f64,
    /// The command saw runs as.
    pub own_program: Vec<String>,
    /// Hears the run's verdict and how many hosts it judged, once every check answered.
    pub verdict_heard: &'a dyn Fn(&str, usize),
}

/// Run a `saw audit` command line, giving the exit status.
pub fn run(parsed: &Parsed, needs: &AuditRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let stream = SharedStream::new(err);
    let mut events_out = stream.writer();
    let events_asked = parsed.text("progress").is_some();
    match covering("audit", events_asked, &mut events_out, INCOMPLETE, |events| audited(parsed, needs, events, &stream, out)) {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(stream.writer(), "{}", did_not_complete("audit", "OSError", &error.to_string()));
            DID_NOT_RUN
        }
    }
}

fn audited(parsed: &Parsed, needs: &AuditRun, events: &ProgressEvents<'_>, stream: &SharedStream<'_>, out: &mut dyn Write) -> io::Result<u8> {
    let env = needs.environment;
    let as_json = parsed.flag("json");
    let verify = parsed.flag("verify_artifacts");
    let slug = parsed.text("repo").filter(|slug| !slug.is_empty());
    let sign_in = (needs.sign_in)();
    for line in &sign_in.reported {
        writeln!(stream.writer(), "{line}")?;
    }
    let token = sign_in.token.as_deref().filter(|token| !token.is_empty());
    if slug.is_some() && token.is_none() {
        let hint = format!("{} Skipping the branch-protection check.\n", no_credential_hint("auditing branch protection", env));
        if as_json { writeln!(stream.writer(), "{hint}")? } else { writeln!(out, "{hint}")? }
    }
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let live = |on_a_terminal: bool| live_output_on(asked, environment_asked(env), on_a_terminal);
    let policy = match host_policy(env)? {
        Ok(policy) => policy,
        Err(notices) => {
            for notice in notices {
                writeln!(stream.writer(), "{notice}")?;
            }
            return Ok(DID_NOT_RUN);
        }
    };
    let session = AuditSession::open(env.clone(), needs.now, policy, verify)?;
    let verifier = session.verifier();
    let host_audit = HostAudit {
        env: session.env(),
        working_folder: std::env::current_dir()?,
        git: session.git(),
        own_program: needs.own_program.clone(),
        runner: needs.runner,
        clock: needs.clock,
        signatures: session.signatures(),
        global_tree: session.global_tree(),
        verifier: verifier.as_ref(),
        branch: BranchToCheck { slug, token, branch: parsed.text("branch").unwrap_or("main"), fetch: needs.transport },
    };
    let checks = host_audit.checks();
    let of = checks.len() as u64;
    events.start(Some(of))?;
    let mut outcomes = Vec::new();
    for (index, check) in (1..).zip(checks) {
        let at = StepAt { index: Some(index), of: Some(of) };
        let label = format!("checking {}…", check.label);
        outcomes.push(show_status_while(&label, at, events, &mut stream.writer(), live(needs.error_is_terminal), || run_check(check)));
    }
    for warning in session.take_warnings() {
        writeln!(stream.writer(), "{warning}")?;
    }
    let also_noted = [as_a_sentence(&live_process_scope_note(&snapshot())), UnexaminedStorage::under(&env.home(), &PathBuf::from("/")).note()];
    if as_json {
        let document = to_string(&as_document(&outcomes, &also_noted), Style::INDENTED).map_err(io::Error::other)?;
        writeln!(out, "{document}")?;
    } else {
        let issues: Vec<HygieneIssue> = outcomes.iter().flat_map(|outcome| outcome.issues.iter().cloned()).collect();
        let report = render_audit_report(&audit_report(&issues, &also_noted, verify), supports_color(env, needs.output_is_terminal), columns(env));
        Typewriter::new(out, live(needs.output_is_terminal)).line(&report)?;
    }
    for reason in session.release() {
        writeln!(stream.writer(), "saw: left behind {}", plain(&SurrogateText::from(reason.as_str()), PLAIN_LIMIT))?;
    }
    let verdict = match audit_ending(&outcomes, true) {
        AuditEnding::RotationUnsafe => "rotation unsafe",
        AuditEnding::Incomplete => "incomplete",
        AuditEnding::IssuesFound => "issues found",
        AuditEnding::Passed => "passed",
    };
    (needs.verdict_heard)(verdict, 1);
    Ok(match audit_ending(&outcomes, parsed.flag("fail")) {
        AuditEnding::RotationUnsafe => ROTATION_UNSAFE,
        AuditEnding::Incomplete => INCOMPLETE,
        AuditEnding::IssuesFound => ISSUES_FOUND,
        AuditEnding::Passed => 0,
    })
}

/// Resolve the policy the host checks judge under from the config saw's hooks were installed with,
/// through the reader every command uses, or give the notices that refused it.
pub(crate) fn host_policy(env: &Environment) -> io::Result<Result<Policy, Vec<String>>> {
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(env)).and_then(|install| install.config).map(PathBuf::from);
    let request = PolicyRequest { named_config: None, installed_with: installed_with.as_deref(), working_folder: &working_folder, acts_on: "the host", switches: Switches::default() };
    let resolution = resolve(&request);
    Ok(resolution.policy.ok_or(resolution.notices))
}
