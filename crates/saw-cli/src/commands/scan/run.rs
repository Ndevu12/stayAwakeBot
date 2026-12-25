//! Runs `saw scan` on local targets: the policy, the targets the command line or the config names,
//! and the progress events that cover the run.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{BaseName, ScanSession};
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::network::Fetch;
use saw_platform::network::github::sign_in::SignIn;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::pager::Pager;
use saw_platform::sandbox::write::WriteError;
use saw_platform::terminal::supports_color;
use saw_present::advisory_database::did_not_complete;
use saw_present::live_output::environment_asked;
use saw_present::progress_events::{Pace, ProgressEvents, covering};
use saw_ui::live_output::{LiveOutputAsked, SharedStream, live_output_on};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::database_gate::database_usable;
use super::delivery::files_asked;
use super::local::scan_in;
use super::progress::RunProgress;
use super::remote::{NO_BRANCHES_BESIDE_A_BASE, NO_REMOTE_BASE, NO_REMOTE_BRANCHES, NO_REMOTE_HISTORY, remote_asked};
use crate::arguments::{Parsed, Value};

pub(super) const INFECTED: u8 = 1;
pub(super) const REFUSED: u8 = 2;
pub(super) const DID_NOT_RUN: u8 = 4;

/// What a `saw scan` run needs from the program that starts it.
pub struct ScanRun<'a> {
    /// The environment the run reads saw's folders and the home folder from.
    pub environment: &'a Environment,
    /// The moment the run starts, which the advisory database's age is counted to.
    pub now: Now,
    /// Read the clock when the report is written.
    pub clock: fn() -> io::Result<Now>,
    /// Whether standard output is a terminal.
    pub output_is_terminal: bool,
    /// Whether standard error is a terminal.
    pub error_is_terminal: bool,
    /// The release saw is, which the SARIF log names.
    pub release: &'a str,
    /// The pager a terminal report asked to be paged goes through.
    pub pager: &'a dyn Pager,
    /// Sends each request an alert makes: the system's `curl` in use, a script in a test.
    pub transport: Fetch<'a>,
    /// Starts the dependency auditors `-x/--external` runs.
    pub auditors: Arc<dyn AuditorPrograms>,
    /// Finds the GitHub sign-in a remote scan clones with.
    pub sign_in: &'a dyn Fn() -> SignIn,
    /// Hears the run's verdict and how many targets it judged, once its report exists.
    pub verdict_heard: &'a dyn Fn(&str, usize),
}

/// Run a `saw scan` command line. Takes the parsed line, what the run needs, and the output and
/// error streams. Returns the exit status.
pub fn run(parsed: &Parsed, needs: &ScanRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let stream = SharedStream::new(err);
    let mut events_out = stream.writer();
    let events_asked = parsed.text("progress").is_some();
    match covering("scan", events_asked, &mut events_out, REFUSED, |events| scanned(parsed, needs, events, &stream, out)) {
        Ok(code) => code,
        Err(error) => {
            let (raised, text) = match error.get_ref().and_then(|inner| inner.downcast_ref::<WriteError>()) {
                Some(WriteError::Redirected(why)) => ("RedirectedPath", why.clone()),
                _ => ("OSError", error.to_string()),
            };
            let _ = writeln!(stream.writer(), "{}", did_not_complete("scan", raised, &text));
            DID_NOT_RUN
        }
    }
}

fn scanned(parsed: &Parsed, needs: &ScanRun, events: &ProgressEvents<'_>, stream: &SharedStream<'_>, out: &mut dyn Write) -> io::Result<u8> {
    let err = &mut stream.writer();
    events.start(None)?;
    if remote_asked(parsed) && parsed.flag("history") {
        writeln!(err, "{NO_REMOTE_HISTORY}")?;
        return Ok(REFUSED);
    }
    if remote_asked(parsed) && parsed.text("base").is_some() {
        writeln!(err, "{NO_REMOTE_BASE}")?;
        return Ok(REFUSED);
    }
    if parsed.flag("branches") && (remote_asked(parsed) || parsed.text("base").is_some()) {
        writeln!(err, "{}", if remote_asked(parsed) { NO_REMOTE_BRANCHES } else { NO_BRANCHES_BESIDE_A_BASE })?;
        return Ok(REFUSED);
    }
    let base = match parsed.text("base").map(|name| BaseName::whole(name).ok_or(name)) {
        None => None,
        Some(Ok(base)) => Some(base),
        Some(Err(short)) => {
            writeln!(err, "error: --base takes a whole name, such as refs/remotes/origin/main, or a whole commit id. A short name can mean a branch or a tag that the change made: {}", plain(&short.into(), PLAIN_LIMIT))?;
            return Ok(REFUSED);
        }
    };
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.path("config"),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: switches(parsed),
    });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let files = match files_asked(parsed, needs.environment, &policy) {
        Ok(files) => files,
        Err(unusable) => {
            writeln!(err, "{unusable}")?;
            return Ok(REFUSED);
        }
    };
    if (parsed.flag("require_db") || policy.requires_advisory_db()) && !database_usable(needs, err)? {
        return Ok(REFUSED);
    }
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, deadline_of(parsed), Arc::clone(&needs.auditors))?;
    let pace = Pace::default();
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let progress = RunProgress {
        events,
        stream,
        pace: &pace,
        live: live_output_on(asked, environment_asked(needs.environment), needs.error_is_terminal) && !events.enabled(),
        colour: supports_color(needs.environment, needs.error_is_terminal),
        environment: needs.environment,
    };
    let scanned = scan_in(parsed, needs, &session, &policy, base.as_ref(), &files, &progress, (out, &mut *err));
    for reason in session.release() {
        writeln!(err, "saw: left behind {}", plain(&SurrogateText::from(reason.as_str()), PLAIN_LIMIT))?;
    }
    scanned
}

/// Read the deadline the run stops at, none for a run given none.
fn deadline_of(parsed: &Parsed) -> Deadline {
    match parsed.values.get("deadline") {
        Some(Value::Number(seconds)) => Deadline::after_seconds(*seconds),
        _ => Deadline::none(),
    }
}

/// Read the switches that widen or narrow what the policy reads. Takes the parsed line. Returns
/// them.
fn switches(parsed: &Parsed) -> Switches {
    let jobs = match parsed.values.get("jobs") {
        Some(Value::Whole(count)) => count.to_i64().and_then(|count| u64::try_from(count).ok()),
        _ => None,
    };
    Switches { no_advisories: parsed.flag("no_advisories"), external_audit: parsed.flag("external_audit"), deep: parsed.flag("deep"), history: parsed.flag("history"), branches: parsed.flag("branches"), jobs, without_test_signatures: false }
}
