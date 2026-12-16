//! Writes the body of an infected target's alert issue: when and what was found, the findings
//! table, and the commands that act on it.

use saw_model::documents::scan::{Confidence, Finding};
use saw_model::scan_report::ScanResult;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, code, table_cell};

const SHOWN_FINDINGS: usize = 25;
const FIX_FINDINGS: &str = "https://saw-docs.ndevuspace.com/go/fix-findings/";
const AUDIT_A_MACHINE: &str = "https://saw-docs.ndevuspace.com/go/audit-a-machine/";

/// Write an infected target's issue body, stamped with the moment of the alert.
pub fn issue_body(result: &ScanResult, stamp: &str) -> String {
    let max_severity = result.max_severity().map_or("None", |severity| severity.name());
    let mut lines = vec![
        format!(
            "StayAwakeBot Security Sentinel detected worm indicators in {} ({}).",
            code(&SurrogateText::from(result.target.as_str()), PLAIN_LIMIT),
            code(&SurrogateText::from(result.source.as_str()), PLAIN_LIMIT)
        ),
        String::new(),
        format!("**Detected at:** {stamp}"),
        format!("**Findings:** {} (max severity: {max_severity})", result.findings.len()),
        String::new(),
        "| Severity | Signature | Path |".to_string(),
        "|----------|-----------|------|".to_string(),
    ];
    let mut ordered: Vec<&Finding> = result.findings.iter().collect();
    ordered.sort_by_key(|finding| finding.confidence != Confidence::Confirmed);
    for finding in ordered.iter().take(SHOWN_FINDINGS) {
        let signature = table_cell(&SurrogateText::from(finding.signature_id.as_str()), PLAIN_LIMIT);
        lines.push(format!("| {} | {signature} | {} |", finding.severity.name(), table_cell(&located(finding), PLAIN_LIMIT)));
    }
    if result.findings.len() > SHOWN_FINDINGS {
        lines.push(String::new());
        lines.push(format!("\u{2026}and {} more; `saw scan` lists them all.", result.findings.len() - SHOWN_FINDINGS));
    }
    lines.extend([
        String::new(),
        "**To remediate:** run `saw fix --pr` against this repository to open a reviewable fix, or `saw fix --branch <name> --pr` for a branch other than the default. Review the change before merging.".to_string(),
        String::new(),
        "This issue was opened automatically, and closes when this repository scans clean. That is a statement about this repository only: a clean repository scan does not establish that any machine which ran this code is clean. If the finding may have executed on a developer machine, run `saw audit` there before rotating any credential.".to_string(),
        String::new(),
        format!("Documentation: {FIX_FINDINGS} \u{b7} {AUDIT_A_MACHINE}"),
    ]);
    lines.join("\n")
}

/// Write a finding's path, with `:<line>` after it when the finding names a line past zero.
fn located(finding: &Finding) -> SurrogateText {
    let mut points = finding.path.code_points();
    if let Some(line) = finding.line.filter(|line| *line != 0) {
        points.extend(format!(":{line}").chars().map(u32::from));
    }
    SurrogateText::from_code_points(points)
}
