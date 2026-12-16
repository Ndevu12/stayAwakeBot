//! Renders the audit's terminal report, wrapped to the terminal and coloured when colour is on.

use saw_model::audit_report::{AuditReport, HeadlineKind, ReportItem, RotationMark};
use saw_ui::icons;
use saw_ui::palette::severity_colour;
use saw_ui::{block, marked_list, paint};

const DETAIL_INDENT: usize = 5;

/// Write the report for the terminal, with no line break at its end.
pub fn render_audit_report(report: &AuditReport, colour: bool, width: usize) -> String {
    let warning = severity_colour("warning");
    let info = severity_colour("info");
    let mut lines = Vec::new();
    lines.push(match report.headline_kind {
        HeadlineKind::AllClear => paint(&format!("{} {}", icons::OK, report.headline), severity_colour("ok"), colour),
        HeadlineKind::NotCovered => paint(&report.headline, warning, colour),
        HeadlineKind::Counted => report.headline.clone(),
    });
    lines.push(String::new());
    lines.extend(rotation_lines(report, colour, width));
    lines.push(String::new());
    if let Some(note) = &report.incident {
        lines.push(paint(&format!("{}  {}", icons::WARNING, note.head), warning, colour));
        let steps: Vec<&str> = note.steps.iter().map(String::as_str).collect();
        lines.extend(marked_list(&steps, note.numbered, DETAIL_INDENT, width, 1, None, colour));
        lines.push(String::new());
    }
    if !report.not_checked.is_empty() {
        lines.push(paint(&format!("{}  Not checked — this run did not cover these:", icons::WARNING), warning, colour));
        for item in &report.not_checked {
            lines.push(format!("  {} {}", paint(icons::UNKNOWN, warning, colour), paint(&item.title, warning, colour)));
            lines.extend(detail_and_fix(item, colour, width));
        }
        lines.push(String::new());
    }
    let headed = report.groups.len() > 1;
    for group in &report.groups {
        if headed {
            lines.push(paint(group.heading, severity_colour(group.rank), colour) + &paint(&format!("  {} {}", icons::META, group.note), info, colour));
        }
        for item in &group.items {
            lines.extend(finding_lines(item, colour, width));
        }
    }
    for note in &report.scope_notes {
        lines.extend(block(note, 2, width, &format!("{} ", icons::META), info, colour));
    }
    lines.join("\n").trim_end().to_string()
}

fn rotation_lines(report: &AuditReport, colour: bool, width: usize) -> Vec<String> {
    let sentence = &report.rotation_sentence;
    let mut lines = vec![match report.rotation_mark {
        RotationMark::Safe => return vec![paint(&format!("{} {sentence}", icons::OK), severity_colour("ok"), colour)],
        RotationMark::Unknown => paint(&format!("{}  {sentence}", icons::UNKNOWN), severity_colour("warning"), colour),
        RotationMark::Unsafe => paint(&format!("{}  {sentence}", icons::WARNING), severity_colour("warning"), colour),
    }];
    for item in &report.unverified_surface {
        lines.extend(detail_and_fix(item, colour, width));
    }
    lines
}

fn detail_and_fix(item: &ReportItem, colour: bool, width: usize) -> Vec<String> {
    let mut lines = block(&item.detail, DETAIL_INDENT, width, "", None, colour);
    lines.extend(block(&item.fix, DETAIL_INDENT, width, &format!("{} fix  ", icons::DETAIL), severity_colour("info"), colour));
    lines
}

fn finding_lines(item: &ReportItem, colour: bool, width: usize) -> Vec<String> {
    let code = severity_colour(&item.rank);
    let mut lines = vec![format!("  {} {}", paint(icon_of(&item.rank), code, colour), paint(&item.title, code, colour))];
    lines.extend(detail_and_fix(item, colour, width));
    if let Some(command) = &item.command {
        lines.extend(command.split('\n').map(|line| format!("       {line}")));
    }
    if let Some(reference) = &item.reference {
        lines.push(format!("     {}{reference}", paint(&format!("{} details: ", icons::DETAIL), severity_colour("info"), colour)));
    }
    lines.push(String::new());
    lines
}

/// The icon of a rank, the info bullet for one with none.
fn icon_of(rank: &str) -> &'static str {
    match rank {
        "ok" => icons::OK,
        "critical" => icons::CRITICAL,
        "warning" => icons::WARNING,
        "unknown" => icons::UNKNOWN,
        _ => icons::INFO,
    }
}
