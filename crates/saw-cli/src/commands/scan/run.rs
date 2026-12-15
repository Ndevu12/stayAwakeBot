//! `saw scan`'s run of local targets, as main's scan service runs one: the policy, the targets the
//! command line or the config names, the scan of each, the report and the verdict.

use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::planner::bare_run_targets;
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve, signature_words};
use saw_engine::scan::{ScanSession, deadline_before_targets};
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::deadline::{Deadline, reached};
use saw_platform::env::Environment;
use saw_platform::sandbox::write::WriteError;
use saw_present::advisory_database::did_not_complete;
use saw_present::scan_output::delivery::deliver;
use saw_present::scan_output::dependency_block::dependency_block;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::{Now, iso_text};
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::database_gate::database_usable;
use super::delivery::{FilesAsked, delivery, files_asked};
use super::nothing_found::why_nothing_at;
use super::targets::scanned_targets;
use super::unported::first_unported;
use crate::arguments::{Parsed, Value};

const INFECTED: u8 = 1;
const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;
const DID_NOT_RUN: u8 = 4;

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
}

/// Run a `saw scan` command line. Takes the parsed line, what the run needs, and the output and
/// error streams. Returns the exit status.
pub fn run(parsed: &Parsed, needs: &ScanRun, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    match scanned(parsed, needs, out, err) {
        Ok(code) => code,
        Err(error) => {
            let (raised, text) = match error.get_ref().and_then(|inner| inner.downcast_ref::<WriteError>()) {
                Some(WriteError::Redirected(why)) => ("RedirectedPath", why.clone()),
                _ => ("OSError", error.to_string()),
            };
            let _ = writeln!(err, "{}", did_not_complete("scan", raised, &text));
            DID_NOT_RUN
        }
    }
}

fn scanned(parsed: &Parsed, needs: &ScanRun, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    if let Some(option) = first_unported(parsed) {
        writeln!(err, "saw scan: {option} is not yet available in this build")?;
        return Ok(NOT_PORTED);
    }
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.text("config").map(Path::new),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: switches(parsed),
    });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    if policy.options().external_audit {
        writeln!(err, "saw scan: the external audit the config turns on is not yet available in this build")?;
        return Ok(NOT_PORTED);
    }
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
    scan_local(parsed, needs, &policy, &files, out, err)
}

fn scan_local(parsed: &Parsed, needs: &ScanRun, policy: &Policy, files: &FilesAsked, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let session = ScanSession::open(needs.environment.clone(), policy, needs.now, deadline_of(parsed))?;
    let scanned = scan_in(&session, parsed, needs, policy, files, out, err);
    for reason in session.release() {
        writeln!(err, "saw: left behind {}", plain(&SurrogateText::from(reason.as_str()), PLAIN_LIMIT))?;
    }
    scanned
}

fn scan_in(session: &ScanSession, parsed: &Parsed, needs: &ScanRun, policy: &Policy, files: &FilesAsked, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let home = session.home();
    let run = session.local_run(policy, parsed.flag("json"));
    let asked: Vec<String> = parsed.list("paths").iter().chain(parsed.list("extra_paths")).cloned().collect();
    let mut patterns = asked.clone();
    if patterns.is_empty() {
        let configured = match policy.configured_local_targets() {
            Ok(configured) => configured,
            Err(unusable) => {
                writeln!(err, "{unusable}")?;
                return Ok(REFUSED);
            }
        };
        patterns = bare_run_targets(configured, &home);
        if configured.is_empty() {
            writeln!(err, "No target named: scanning your home folder. `saw scan .` scans only the folder you are in.")?;
        }
    }
    let planned = match catch_unwind(AssertUnwindSafe(|| run.plan(&patterns))) {
        Ok(planned) => planned,
        Err(carried) if reached(&*carried) => return delivered(session, parsed, needs, files, vec![deadline_before_targets(&asked)], out, err),
        Err(carried) => resume_unwind(carried),
    };
    if session.deadline_passed() {
        return delivered(session, parsed, needs, files, vec![deadline_before_targets(&asked)], out, err);
    }
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            writeln!(err, "{}", did_not_complete("scan", "PatternError", &format!("{error:?}")))?;
            return Ok(DID_NOT_RUN);
        }
    };
    if plan.targets.is_empty() {
        for pattern in &patterns {
            writeln!(err, "error: {}.", why_nothing_at(pattern, &home))?;
        }
        writeln!(err, "Nothing was scanned.")?;
        return Ok(REFUSED);
    }
    let results = scanned_targets(session, policy, parsed.flag("json"), &plan.targets, err)?;
    delivered(session, parsed, needs, files, results, out, err)
}

/// Deliver a run's report from its results and give its verdict: the exit status.
fn delivered(session: &ScanSession, parsed: &Parsed, needs: &ScanRun, files: &FilesAsked, results: Vec<ScanResult>, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let report = ScanReport { generated_at: iso_text(&(needs.clock)()?), results };
    deliver(&report, &signature_words(), &delivery(parsed, needs, files), session.scratch(), out, err)?;
    if let Some(block) = dependency_block(&report.results) {
        writeln!(err, "{block}")?;
    }
    verdict(&report, err)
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
    Switches { no_advisories: parsed.flag("no_advisories"), external_audit: false, deep: parsed.flag("deep"), history: parsed.flag("history"), jobs }
}

/// Give the run's verdict, as main's scan does, naming each target that could not be scanned.
/// Takes the report and the error stream. Returns the exit status.
fn verdict(report: &ScanReport, err: &mut dyn Write) -> io::Result<u8> {
    if report.any_infected() {
        return Ok(INFECTED);
    }
    if !report.any_error() {
        return Ok(0);
    }
    let errored: Vec<_> = report.results.iter().filter(|result| result.has_error()).collect();
    writeln!(err, "error: {} target(s) could not be scanned, so they are not clean:", errored.len())?;
    for result in errored {
        let shown = |text: &str| plain(&SurrogateText::from(text), PLAIN_LIMIT);
        writeln!(err, "  {} \u{2014} {}", shown(&result.target), shown(result.error.as_deref().unwrap_or_default()))?;
    }
    Ok(REFUSED)
}
