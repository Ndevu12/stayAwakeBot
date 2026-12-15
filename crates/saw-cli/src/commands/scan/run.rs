//! `saw scan`'s run of local targets, as main's scan service runs one: the policy, the targets the
//! command line or the config names, the scan of each, the report and the verdict.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::planner::bare_run_targets;
use saw_engine::policy::advisory_cache::{CacheRequirements, advisory_cache_folder, advisory_cache_report};
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve, signature_words};
use saw_engine::scan::ScanSession;
use saw_model::advisory_cache::CacheReading;
use saw_model::scan_report::ScanReport;
use saw_platform::env::Environment;
use saw_platform::sandbox::write::WriteError;
use saw_present::advisory_database::did_not_complete;
use saw_present::scan_output::delivery::deliver;
use saw_present::scan_output::dependency_block::dependency_block;
use saw_present::scan_output::target_line::finished_target_line;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::{Now, iso_text};
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::delivery::{FilesAsked, delivery, files_asked};
use super::nothing_found::why_nothing_at;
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
    let session = ScanSession::open(needs.environment.clone(), policy, needs.now)?;
    let scanned = scan_in(&session, parsed, needs, policy, files, out, err);
    for reason in session.release() {
        writeln!(err, "saw: left behind {}", plain(&SurrogateText::from(reason.as_str()), PLAIN_LIMIT))?;
    }
    scanned
}

fn scan_in(session: &ScanSession, parsed: &Parsed, needs: &ScanRun, policy: &Policy, files: &FilesAsked, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let home = session.home();
    let run = session.local_run(policy, parsed.flag("json"));
    let mut patterns: Vec<String> = parsed.list("paths").iter().chain(parsed.list("extra_paths")).cloned().collect();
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
    let plan = match run.plan(&patterns) {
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
    let (total, mut done, mut unwritten) = (plan.targets.len(), 0, None);
    let results = run.scan_each(&plan.targets, |result| {
        done += 1;
        if total > 1 && unwritten.is_none() {
            unwritten = writeln!(err, "{}", finished_target_line(done, total, result)).err();
        }
    });
    if let Some(error) = unwritten {
        return Err(error);
    }
    for warning in session.warnings() {
        writeln!(err, "{warning}")?;
    }
    let report = ScanReport { generated_at: iso_text(&(needs.clock)()?), results };
    deliver(&report, &signature_words(), &delivery(parsed, needs, files), session.scratch(), out, err)?;
    if let Some(block) = dependency_block(&report.results) {
        writeln!(err, "{block}")?;
    }
    verdict(&report, err)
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

/// Check the advisory database a run that requires one reads, as main's `--require-db` gate does.
/// Takes what the run needs and the error stream. Returns whether the database can be used.
fn database_usable(needs: &ScanRun, err: &mut dyn Write) -> io::Result<bool> {
    let folder = advisory_cache_folder(needs.environment, None);
    let report = advisory_cache_report(&folder, &needs.now, CacheRequirements { snapshot: None, most_days: None })
        .map_err(|raised| io::Error::other(format!("{}: {}", raised.exception, raised.text)))?;
    let refused = match report.reading {
        CacheReading::Absent { .. } => "advisory DB not found \u{2014} run `saw db update`.".to_string(),
        CacheReading::Present(found) if !found.schema_compatible => {
            format!("advisory DB is an older format (schema {}) \u{2014} run `saw db update`.", found.schema.shown)
        }
        CacheReading::Present(found) if !found.saved_by_this_saw => {
            "this advisory database was saved by an older saw \u{2014} run `saw db update`.".to_string()
        }
        CacheReading::Present(found) if !found.integrity_ok => {
            format!("advisory DB integrity check FAILED ({}) \u{2014} run `saw db update`.", found.mismatches.join(", "))
        }
        CacheReading::Present(_) => return Ok(true),
    };
    writeln!(err, "saw scan --require-db: {refused}")?;
    Ok(false)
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
