//! `saw db status`: the command line it accepts, and its run.

use std::io::Write;

use saw_engine::policy::advisory_cache::{CacheRequirements, advisory_cache_folder, advisory_cache_report};
use saw_model::advisory_cache::CacheReading;
use saw_present::advisory_database::{absent_report, did_not_complete, health_report, problem_line};
use saw_present::advisory_database_json::health_json;

use super::{DID_NOT_RUN, DbRun};
use crate::arguments::{Command, Opt, Parsed, Value};
use crate::arguments::value_types::whole_number;
use crate::commands::shared_options;

/// Return the `db status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("show the advisory DB's snapshot, age, counts and integrity"),
        description: "Report the offline advisory cache: snapshot fingerprint, age, per-ecosystem counts, and a content-hash integrity check. Exits non-zero if the DB is absent, fails integrity, is older than --max-age-days, or doesn't match --require-snapshot — so CI can pin a reproducible DB.",
        examples: &[
            ("saw db status", "snapshot, age, counts, integrity"),
            ("saw db status --max-age-days 30", "CI gate: fail if it is stale"),
            ("saw db status --require-snapshot DIGEST", "pin a reproducible DB"),
            ("saw db status --json", "the health report, for a program to read"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::value(&["--cache-dir"], "cache_dir", None, "advisory cache location"),
            Opt::value(&["--require-snapshot"], "require_snapshot", Some("DIGEST"), "exit non-zero unless the DB's snapshot equals DIGEST (pin for reproducible CI)"),
            Opt::value(&["--max-age-days"], "max_age_days", Some("N"), "exit non-zero if the DB is older than N days").converting(whole_number),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}

/// Report the advisory database's health. Takes the parsed line, what the run needs, and the
/// output and error streams. Returns the exit status.
pub fn run(parsed: &Parsed, needs: &DbRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let folder = advisory_cache_folder(needs.environment, parsed.text("cache_dir"));
    let most_days = match parsed.values.get("max_age_days") {
        Some(Value::Whole(days)) => Some(days),
        _ => None,
    };
    let required = CacheRequirements { snapshot: parsed.text("require_snapshot"), most_days };
    let read = || advisory_cache_report(&folder, &needs.now, required);
    let report = match shared_options::show_step_while("reading the advisory cache…", parsed, needs.environment, needs.error_is_terminal, err, read) {
        Ok(report) => report,
        Err(raised) => {
            let _ = writeln!(err, "{}", did_not_complete("db", &raised.exception, &raised.text));
            return DID_NOT_RUN;
        }
    };
    if parsed.flag("json") {
        match health_json(&report.reading, report.verdict(), report.update_needed()) {
            Ok(document) => {
                let _ = write!(out, "{document}");
            }
            Err(error) => {
                let _ = writeln!(err, "{}", did_not_complete("db", "TypeError", &error));
                return DID_NOT_RUN;
            }
        }
    } else {
        let shown = match &report.reading {
            CacheReading::Absent { folder } => absent_report(folder),
            CacheReading::Present(health) => health_report(health),
        };
        let _ = shared_options::typed_out(parsed, needs.environment, needs.output_is_terminal, out).line(&shown.to_string());
    }
    for problem in &report.problems {
        let _ = writeln!(err, "{}", problem_line(problem));
    }
    report.exit_status()
}
