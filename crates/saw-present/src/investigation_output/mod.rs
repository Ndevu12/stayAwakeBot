//! Writes an investigation's report folder: the incident report, the clean-up checklist, the
//! indicators as STIX, MISP and CSV, the timeline, the JSON document and a redacted copy of each.

mod cleanup;
mod incident;
mod incident_html;
mod incident_markdown;
mod incident_now;
mod incident_spread;
mod indicators_csv;
mod json_values;
mod misp;
mod ref_groups;
pub mod redaction;
mod stix;
pub mod stix_ids;
mod story;
mod summary_lines;
mod timeline;
mod words;

use std::io;
use std::path::{Path, PathBuf};

use saw_model::documents::investigation::Investigation;
use saw_platform::sandbox::write::{AtALink, Mode, new_folder, replace};
use saw_utils::json::writing::{Style, to_string};

pub use indicators_csv::INDICATOR_COLUMNS;
pub use summary_lines::repository_lines;
pub use timeline::TIMELINE_COLUMNS;

/// The folder under the output the reports are written into.
pub const REPORT_FOLDER: &str = "report";
/// The folder inside the report folder the redacted copy is written into.
pub const REDACTED_FOLDER: &str = "redacted";
const REPORT_FILE_MODE: u32 = 0o600;
const REPORT_FOLDER_MODE: u32 = 0o700;

/// Write a new `<output>/report/` with every report and its redacted copy in `redacted/`, and give the
/// report folder's path, refusing any entry of either name that is already there.
pub fn write_report_folder(output: &Path, investigation: &Investigation) -> io::Result<PathBuf> {
    let folder = output.join(REPORT_FOLDER);
    write_reports(output, REPORT_FOLDER, investigation)?;
    write_reports(&folder, REDACTED_FOLDER, &redaction::redacted(investigation))?;
    Ok(folder)
}

/// Give each report file's name and text.
pub fn rendered_reports(investigation: &Investigation) -> Result<Vec<(&'static str, String)>, String> {
    let title = incident::incident_title(investigation);
    let story = incident::incident_sections(investigation);
    let cleanup_title = format!("Clean-up: {}", investigation.accounts.join(", "));
    Ok(vec![
        ("investigation.json", to_string(investigation, Style::INDENTED).map_err(|error| error.to_string())? + "\n"),
        ("incident.md", incident_markdown::markdown(&title, &story)),
        ("incident.html", incident_html::html_page(&title, &story)),
        ("cleanup.md", incident_markdown::markdown(&cleanup_title, &cleanup::cleanup_sections(investigation))),
        ("indicators.stix.json", stix::stix_bundle(investigation)?),
        ("indicators.misp.json", misp::misp_event(investigation)?),
        ("indicators.csv", indicators_csv::indicators_csv(investigation)),
        ("timeline.csv", timeline::timeline_csv(investigation)),
        ("timeline.jsonl", timeline::timeline_jsonl(investigation)?),
    ])
}

fn write_reports(parent: &Path, name: &str, investigation: &Investigation) -> io::Result<()> {
    let reports = rendered_reports(investigation).map_err(io::Error::other)?;
    let folder = parent.join(name);
    if let Err(error) = new_folder(parent, name, REPORT_FOLDER_MODE, 1) {
        return Err(match std::fs::symlink_metadata(&folder) {
            Ok(_) => io::Error::new(io::ErrorKind::AlreadyExists, format!("{} is already there: saw writes the report into a new folder", folder.display())),
            Err(_) => io::Error::other(error.to_string()),
        });
    }
    for (name, text) in reports {
        replace(&folder.join(name), text.as_bytes(), Mode::Set(REPORT_FILE_MODE), AtALink::Refuse)?;
    }
    Ok(())
}
