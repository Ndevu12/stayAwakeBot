//! The scan report on the terminal: a table of the targets that need attention, the clean ones
//! counted when there are many, then what was found, the advisories and the notes.

mod findings;
mod weaknesses;

use saw_model::documents::scan::{ScanDocument, TargetResult};
use saw_model::scan_report::{ScanReport, Standing};
use saw_model::signature_words::SignatureWords;
use saw_ui::icons::{INFO, META, WARNING};
use saw_ui::palette::status_colour;
use saw_ui::{LINE, paint, rule};
use saw_utils::safe_text::plain;

use super::allowlist::unused_rules;
use super::host_note::host_note;
use super::notes::{coverage_notes, stored_payloads};
use super::order::{label, report_order};
use super::safe::plain_text;

/// Above this many targets, the clean ones are counted instead of listed.
pub const COLLAPSE_CLEAN_OVER: usize = 40;

/// The most characters of a note a line shows: a note may quote names, so it runs longer than a field.
const NOTE_LIMIT: usize = 2000;

/// How the terminal report is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalLayout {
    /// Colour the statuses and severities.
    pub color: bool,
    /// Count the clean targets instead of listing them above this many targets; 0 lists them all.
    pub collapse_clean_over: usize,
    /// Show each finding and advisory; without it, point at the full report.
    pub detail: bool,
}

/// Write the scan report for the terminal. Takes the report, the signatures' words and the layout.
/// Returns the text.
pub fn render_terminal(report: &ScanReport, words: &SignatureWords, layout: TerminalLayout) -> String {
    let document = report.to_document();
    let mut out = vec![format!("Security scan — {}", document.generated_at), String::new(), header(&document), String::new()];
    if document.results.is_empty() {
        out.extend(["No targets scanned.".to_string(), String::new(), host_note(&document, words, plain)]);
        return out.join("\n") + "\n";
    }
    let ordered = report_order(&document.results);
    out.extend(table(&document, &ordered, layout));
    out.extend(findings::flagged(&ordered, words, layout));
    out.extend(findings::advised(&document, &ordered, words, layout));
    out.extend(weaknesses::weaknesses(&ordered, words, layout));
    out.extend(findings::accepted(&document, &ordered, words, layout));
    if document.summary.suspicious > 0 {
        out.extend([String::new(), "SUSPECT: something to review by hand; saw does not report it as malware.".to_string()]);
    }
    if document.summary.residue > 0 {
        out.extend([String::new(), "residue: nothing here runs, but these files are not what the project would carry.".to_string()]);
    }
    let stored = stored_payloads(&document);
    if !stored.is_empty() {
        out.extend([String::new(), "Stored in history:".to_string()]);
        out.extend(stored.iter().map(|text| format!("  {WARNING} {}", plain_text(text, NOTE_LIMIT))));
    }
    if let Some(unused) = unused_rules(&document, plain) {
        out.extend([String::new(), unused]);
    }
    let notes = coverage_notes(&document);
    if !notes.is_empty() {
        out.extend([String::new(), "Notes:".to_string()]);
        out.extend(notes.iter().map(|note| format!("  {INFO} {}", plain(note, NOTE_LIMIT))));
    }
    out.extend([String::new(), host_note(&document, words, plain)]);
    out.join("\n") + "\n"
}

fn header(document: &ScanDocument) -> String {
    let s = &document.summary;
    let mut header = format!(
        "{} targets {META} {} infected {META} {} suspicious {META} {} residue {META} {} findings ({} critical, {} high)",
        s.targets, s.infected, s.suspicious, s.residue, s.findings, s.critical, s.high
    );
    if s.advisories > 0 {
        header.push_str(&format!(" {META} {} advisories", s.advisories));
    }
    let weaknesses = weaknesses::count(&document.results);
    if weaknesses > 0 {
        let noun = if weaknesses == 1 { "weakness" } else { "weaknesses" };
        header.push_str(&format!(" {META} {weaknesses} {noun}"));
    }
    if document.accepted() > 0 {
        header.push_str(&format!(" {META} {} accepted", document.accepted()));
    }
    header
}

/// Write the table of targets, and the count of clean ones left out of it.
fn table(document: &ScanDocument, ordered: &[&TargetResult], layout: TerminalLayout) -> Vec<String> {
    let collapse = layout.collapse_clean_over > 0 && document.results.len() > layout.collapse_clean_over;
    let rows: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !collapse || result.standing() != Standing::Clean).collect();
    let mut out = Vec::new();
    if !rows.is_empty() {
        let headers = ["STATUS", "FINDINGS", "SEVERITY", "TARGET"];
        let body: Vec<[String; 4]> = rows
            .iter()
            .map(|result| {
                let severity = result.summary.max_severity.map_or("—", |severity| severity.name());
                [label(result).to_string(), result.summary.total.to_string(), severity.to_string(), plain(&result.target, 300)]
            })
            .collect();
        let widths: Vec<usize> = (0..4).map(|i| body.iter().map(|row| row[i].chars().count()).chain([headers[i].chars().count()]).max().unwrap_or(0)).collect();
        out.push((0..4).map(|i| format!("{:<width$}", headers[i], width = widths[i])).collect::<Vec<_>>().join("  "));
        out.push(widths.iter().map(|width| rule(*width, LINE)).collect::<Vec<_>>().join("  "));
        for [status, total, severity, target] in &body {
            let status_cell = paint(&format!("{status:<width$}", width = widths[0]), status_colour(status), layout.color);
            out.push(format!("{status_cell}  {total:<total_width$}  {severity:<severity_width$}  {target}", total_width = widths[1], severity_width = widths[2]));
        }
    }
    let clean = document.results.len() - rows.len();
    if clean > 0 {
        let noun = if clean == 1 { "repository" } else { "repositories" };
        out.push(paint(&format!("… and {clean} clean {noun} — full inventory in the --json / -d report"), status_colour("clean"), layout.color));
    }
    out
}
