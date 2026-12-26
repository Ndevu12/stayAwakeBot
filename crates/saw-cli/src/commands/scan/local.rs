//! Scans the local targets of a `saw scan` run: finds them, scans each while it tells their progress,
//! delivers the report and gives the verdict.

use std::io::{self, Write};
use std::panic::resume_unwind;
use std::path::PathBuf;

use saw_engine::judge::unused_rules;
use saw_engine::planner::{PlannedTarget, from_the_shells_folder};
use saw_engine::policy::{Policy, signature_words};
use saw_engine::scan::{BaseName, ScanSession, compare_with_base, deadline_before_targets};
use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::deadline::reached;
use saw_present::advisory_database::did_not_complete;
use saw_present::progress_events::{HEARTBEAT, with_heartbeat};
use saw_present::scan_output::alerts::Alerting;
use saw_present::scan_output::delivery::deliver;
use saw_present::scan_output::dependency_block::dependency_block;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::iso_text;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::delivery::{FilesAsked, alert_settings, delivery};
use super::nothing_found::why_nothing_at;
use super::planning::{planned, say_found};
use super::progress::RunProgress;
use super::remote::{remote_asked, remote_results};
use super::run::{DID_NOT_RUN, INFECTED, REFUSED, ScanRun};
use super::targets::scanned_targets;
use crate::arguments::Parsed;
use crate::commands::config_left_out::say_config_left_out;

/// What finding and scanning the targets gave: the results to deliver, or the status of a run that
/// stopped first.
pub(super) enum Scanned {
    Results(Vec<ScanResult>),
    /// The results of targets that are each a part of a folder or a repository.
    OfParts(Vec<ScanResult>),
    Stopped(u8),
}

/// Find and scan the targets in a session, deliver the report and give the verdict: the exit status.
pub(super) fn scan_in(parsed: &Parsed, needs: &ScanRun, session: &ScanSession, policy: &Policy, base: Option<&BaseName>, files: &FilesAsked, progress: &RunProgress<'_, '_, '_>, streams: (&mut dyn Write, &mut dyn Write)) -> io::Result<u8> {
    let (out, err) = streams;
    let scanned = with_heartbeat(progress.events, progress.pace, HEARTBEAT, || results_of(parsed, needs, session, policy, base, progress, err))?;
    let (results, whole) = match scanned {
        Scanned::Results(results) => (results, true),
        Scanned::OfParts(results) => (results, false),
        Scanned::Stopped(code) => return Ok(code),
    };
    let mut report = ScanReport { generated_at: iso_text(&(needs.clock)()?), results, unused_allowlist_rules: Vec::new() };
    if whole && !report.any_error() {
        report.unused_allowlist_rules = unused_rules(policy.allowlist(), &report.results);
    }
    let settings = if parsed.flag("alert") { Some(alert_settings(needs.environment, (needs.clock)()?)) } else { None };
    let alerts = settings.as_ref().map(|settings| Alerting { settings, fetch: needs.transport });
    deliver(&report, &signature_words(), &delivery(parsed, needs, files, alerts), session.scratch(), out, err)?;
    if let Some(block) = dependency_block(&report.results) {
        writeln!(err, "{block}")?;
    }
    (needs.verdict_heard)(run_verdict(&report), report.results.len());
    verdict(&report, err)
}

/// Name the run's verdict by its worst target, a target not scanned coming after a suspicious one.
fn run_verdict(report: &ScanReport) -> &'static str {
    if report.any_infected() {
        "infected"
    } else if report.any_suspicious() {
        "suspicious"
    } else if report.any_error() {
        "not all scanned"
    } else if report.any_residue() {
        "residue"
    } else {
        "clean"
    }
}

/// Find the targets the line, the config or a remote run names and scan them, giving their results or
/// the status of a run that found none or could not read a pattern.
fn results_of(parsed: &Parsed, needs: &ScanRun, session: &ScanSession, policy: &Policy, base: Option<&BaseName>, progress: &RunProgress<'_, '_, '_>, err: &mut dyn Write) -> io::Result<Scanned> {
    if remote_asked(parsed) {
        return remote_results(parsed, needs, session, policy, progress, err);
    }
    let home = session.home();
    let run = session.local_run(policy, parsed.flag("json"));
    let asked: Vec<SurrogateText> = parsed.paths("paths").iter().chain(parsed.paths("extra_paths")).cloned().collect();
    let mut patterns = from_the_shells_folder(asked.clone(), needs.environment.get("PWD").map(PathBuf::from));
    if patterns.is_empty() {
        let configured = match policy.configured_local_targets() {
            Ok(configured) => configured,
            Err(unusable) => {
                writeln!(err, "{unusable}")?;
                return Ok(Scanned::Stopped(REFUSED));
            }
        };
        patterns = run.bare_run_targets(configured);
        if configured.is_empty() {
            writeln!(err, "No target named: scanning your home folder. `saw scan .` scans only the folder you are in.")?;
        }
    }
    let planned = match planned(&run, &patterns, !asked.is_empty(), progress) {
        Ok(planned) => planned,
        Err(carried) if reached(&*carried) => return Ok(Scanned::Results(vec![deadline_before_targets(&asked)])),
        Err(carried) => resume_unwind(carried),
    };
    if session.deadline_passed() {
        return Ok(Scanned::Results(vec![deadline_before_targets(&asked)]));
    }
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            writeln!(err, "{}", did_not_complete("scan", "PatternError", &format!("{error:?}")))?;
            return Ok(Scanned::Stopped(DID_NOT_RUN));
        }
    };
    if plan.targets.is_empty() {
        for pattern in &patterns {
            writeln!(err, "error: {}.", why_nothing_at(pattern, &home))?;
        }
        writeln!(err, "Nothing was scanned.")?;
        return Ok(Scanned::Stopped(REFUSED));
    }
    say_found(&plan, progress, err)?;
    say_config_left_out(&policy.bytes().recorded_files(), plan.targets.iter().map(PlannedTarget::repository_judged), session.git(), &home, err)?;
    let of_parts = plan.targets.iter().any(|target| target.within.is_some() || target.include_only.is_some());
    let mut results = scanned_targets(session, policy, parsed.flag("json"), &plan.targets, progress, err)?;
    if let Some(base) = base {
        for (target, result) in plan.targets.iter().zip(&mut results) {
            compare_with_base(session, policy, base, target, result);
        }
    }
    Ok(if of_parts { Scanned::OfParts(results) } else { Scanned::Results(results) })
}

/// Give the run's verdict, naming each target that could not be scanned: the exit status.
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
        let shown = |text: &SurrogateText| plain(text, PLAIN_LIMIT);
        writeln!(err, "  {} \u{2014} {}", shown(&result.target), shown(&result.error.as_deref().unwrap_or_default().into()))?;
    }
    Ok(REFUSED)
}
