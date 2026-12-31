//! Delivers a finished scan report: the terminal report or the JSON document, the SARIF log, the
//! report files, the full report kept for a large scan, and the pointer at the written report.

mod files;
mod link;
mod paging;
mod pointer;

use std::io::{self, Write};
use std::path::Path;

use saw_model::scan_report::ScanReport;
use saw_model::signature_words::SignatureWords;
use saw_platform::sandbox::scratch::Scratch;
use saw_ui::live_output::Typewriter;

pub use files::{LATEST_JSON, LATEST_MARKDOWN, write_bundle, write_sarif_log};
pub use link::{file_uri, path_link};
pub use paging::{Paging, page};
pub use pointer::report_pointer;

use crate::scan_output::alerts::{Alerting, send_alerts};
use crate::scan_output::json::render_json;
use crate::scan_output::terminal::{COLLAPSE_CLEAN_OVER, TerminalLayout, render_terminal};

/// Above this many targets, the terminal report leaves the detail to the full report.
pub const LARGE_FLEET: usize = 25;
/// Above this many findings, advisories and weaknesses, the terminal report leaves the detail to the full report.
pub const MANY_FINDINGS: usize = 200;

/// What the command line and the terminal ask of one delivery.
#[derive(Debug, Clone, Copy)]
pub struct Delivery<'a> {
    /// Print the JSON document, not the terminal report.
    pub json: bool,
    /// Write the terminal report a word at a time.
    pub live: bool,
    /// Whether standard output takes colour.
    pub output_colour: bool,
    /// Whether standard error takes colour.
    pub error_colour: bool,
    /// The SARIF log's path, when one is asked for.
    pub sarif: Option<&'a Path>,
    /// The folder the report files are asked into, when one is.
    pub reports_dir: Option<&'a Path>,
    /// The release saw is.
    pub release: &'a str,
    /// The pager the terminal report goes through, when it is paged.
    pub paging: Option<Paging<'a>>,
    /// The alerts sent once the report files are written, when `--alert` is given.
    pub alerts: Option<Alerting<'a>>,
}

/// Tell whether the terminal report leaves its detail to the full report. Takes the report and whether
/// the JSON document is printed. Returns the answer.
pub fn spills(report: &ScanReport, json: bool) -> bool {
    let detail: usize = report.results.iter().map(|result| result.findings.len() + result.advisories.len() + result.weaknesses.len() + result.accepted.len()).sum();
    !json && (report.results.len() > LARGE_FLEET || detail > MANY_FINDINGS)
}

/// Deliver a report: the folder for its files chosen, the report printed, its files written, the
/// alerts sent, and the pointer at the files, from the delivery, the run's scratch and both streams.
pub fn deliver(report: &ScanReport, words: &SignatureWords, delivery: &Delivery, scratch: &Scratch, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let spill = spills(report, delivery.json);
    let destination = match delivery.reports_dir {
        Some(folder) => Some(scratch.destination_dir(folder, "security reports")?),
        None => None,
    };
    if let Some(notice) = destination.as_ref().and_then(|chosen| chosen.notice.as_ref()) {
        writeln!(err, "{notice}")?;
    }
    if delivery.json {
        out.write_all(render_json(report, words).map_err(io::Error::other)?.as_bytes())?;
        out.flush()?;
    } else {
        let layout = TerminalLayout { color: delivery.output_colour, collapse_clean_over: COLLAPSE_CLEAN_OVER, detail: !spill };
        let text = render_terminal(report, words, layout);
        match &delivery.paging {
            Some(paging) => page(&text, paging, out)?,
            None => Typewriter::new(out, delivery.live).write(&text)?,
        }
    }
    if let Some(path) = delivery.sarif {
        write_sarif_log(path, report, words, delivery.release, scratch, err)?;
    }
    let mut report_path = match destination {
        Some(chosen) => Some(write_bundle(&chosen.folder, report, words)?),
        None => None,
    };
    if let Some(alerting) = &delivery.alerts {
        if delivery.json {
            let mut notes = Vec::new();
            send_alerts(report, alerting, &mut notes, err)?;
            err.write_all(&notes)?;
        } else {
            send_alerts(report, alerting, out, err)?;
        }
    }
    if spill && report_path.is_none() {
        report_path = Some(write_bundle(&scratch.kept_dir("the full report")?, report, words)?);
    }
    if let Some(path) = report_path {
        let reason = if report.results.len() > LARGE_FLEET { format!("{} repositories", report.results.len()) } else { String::new() };
        writeln!(err, "{}", report_pointer(&path, spill, &reason, delivery.error_colour))?;
    }
    Ok(())
}
