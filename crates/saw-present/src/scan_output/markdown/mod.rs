//! The scan report kept as Markdown, as the `-d` bundle's `latest.md` holds it: every target listed,
//! worst first, and every piece of evidence fingerprinted, never quoted.

mod findings;

use saw_model::documents::scan::{ScanDocument, TargetResult};
use saw_model::scan_report::dependency_actions::{WHAT_THEY_CHANGE_MARKDOWN, dependency_actions, markdown_lines};
use saw_model::scan_report::{ScanReport, Standing};
use saw_model::signature_words::SignatureWords;
use saw_ui::icons::{self, META};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{code, table_cell};

use super::allowlist::unused_rules;
use super::host_note::host_note;
use super::notes::{coverage_notes, stored_payloads};
use super::order::report_order;
use super::safe::FIELD_LIMIT;

/// The most packages under one heading of the dependency block.
const ACTION_LIMIT: usize = 50;

const VERDICTS: &str = "_Verdict: **infected**: malicious code is in this target. **suspicious**: something to review by hand; saw does not report it as malware. **residue**: nothing here runs, but this is not what the project would carry._";

/// Write the scan report as Markdown. Takes the report and the signatures' words. Returns the text.
pub fn render_markdown(report: &ScanReport, words: &SignatureWords) -> String {
    let document = report.to_document();
    let s = &document.summary;
    let mut out = vec![format!("# Security scan — {}", document.generated_at), String::new()];
    out.extend(action_block(&document));
    out.extend([
        format!(
            "**{} targets** {META} {} infected {META} {} suspicious {META} {} residue {META} {} findings ({} critical, {} high)",
            s.targets, s.infected, s.suspicious, s.residue, s.findings, s.critical, s.high
        ),
        String::new(),
        VERDICTS.to_string(),
        String::new(),
        "| Target | Source | Status | Findings | Top severity |".to_string(),
        "|--------|--------|--------|----------|--------------|".to_string(),
    ]);
    let ordered = report_order(&document.results);
    out.extend(ordered.iter().map(|result| table_row(result)));
    out.extend(findings::found(&document, &ordered, words));
    out.extend(findings::advised(&ordered, words));
    out.extend(findings::weaknesses(&ordered, words));
    out.extend(findings::accepted(&document, &ordered, words));
    let stored = stored_payloads(&document);
    if !stored.is_empty() {
        out.extend(["## Stored in history".to_string(), String::new()]);
        out.extend(stored.iter().map(|text| format!("- {}", code(&text.as_str().into(), FIELD_LIMIT))));
        out.push(String::new());
    }
    if let Some(unused) = unused_rules(&document, code) {
        out.extend([unused, String::new()]);
    }
    let notes = coverage_notes(&document);
    if !notes.is_empty() {
        out.extend(["## Notes".to_string(), String::new()]);
        out.extend(notes.iter().map(|note| format!("- {}", code(note, FIELD_LIMIT))));
        out.push(String::new());
    }
    if out.last().is_some_and(|line| !line.is_empty()) {
        out.push(String::new());
    }
    out.extend([host_note(&document, words, code), String::new()]);
    out.join("\n") + "\n"
}

fn table_row(result: &TargetResult) -> String {
    let status = status_shown(result);
    let severity = result.summary.max_severity.map_or("—", |severity| severity.name());
    let cell = |text: &SurrogateText| table_cell(text, FIELD_LIMIT);
    format!("| {} | {} | {status} | {} | {severity} |", cell(&result.target), cell(&result.source.as_str().into()), result.summary.total)
}

/// Name a target's standing as main's Markdown report names it, with the toolkit's icon in
/// place of main's emoji. Takes the target. Returns the status.
fn status_shown(result: &TargetResult) -> String {
    let (mark, words) = match result.standing() {
        Standing::Infected => (icons::CRITICAL, "INFECTED"),
        Standing::Suspicious => (icons::INFO, "SUSPICIOUS"),
        Standing::Unread => (icons::UNKNOWN, "error"),
        Standing::Residue => (icons::INFO, "RESIDUE"),
        Standing::Clean => (icons::OK, "clean"),
    };
    format!("{mark} {words}")
}

/// Write the flagged dependencies of the whole report, with the commands that remove them. Returns
/// the lines, none when nothing flagged names a package.
fn action_block(document: &ScanDocument) -> Vec<String> {
    let actions = dependency_actions(document.results.iter().flat_map(|result| result.findings.iter().chain(&result.advisories)));
    if actions.is_empty() {
        return Vec::new();
    }
    let mut out = vec!["## Compromised dependencies".to_string(), String::new(), "```sh".to_string()];
    for (title, group) in [("known-malicious — remove and replace these", &actions.malicious), ("affected by an advisory — move off these", &actions.vulnerable)] {
        if !group.is_empty() {
            out.push(format!("# {title}"));
            out.extend(markdown_lines(group, ACTION_LIMIT));
            out.push(String::new());
        }
    }
    out.extend(["```".to_string(), String::new(), WHAT_THEY_CHANGE_MARKDOWN.to_string(), String::new()]);
    out
}
