//! The de-duplicated issue `saw fix` opens when it cannot open a pull request: its title, body and
//! label.

use saw_model::finding::{Confidence, Finding};
use saw_model::fix_report::submit_result::ISSUE_LABEL;
use saw_utils::safe_text::{self, PLAIN_LIMIT};

use super::safe::{code, finding_location, sanitized};

/// The most findings the issue lists.
const FINDINGS_SHOWN: usize = 50;

/// Say how many findings a list left out and how to see them all.
pub fn left_out_line(left: usize) -> String {
    format!("…and {left} more; `saw scan` lists them all.")
}

/// Put the confirmed findings first, each group in its own order.
pub fn confirmed_first(findings: &[Finding]) -> Vec<&Finding> {
    let (confirmed, rest): (Vec<&Finding>, Vec<&Finding>) = findings.iter().partition(|finding| finding.confidence == Confidence::Confirmed);
    confirmed.into_iter().chain(rest).collect()
}

/// The notify issue's title, body and label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueSpec {
    pub title: String,
    pub body: String,
    pub label: String,
}

/// Write the notify issue's body.
pub fn issue_body(slug: &str, findings: &[Finding]) -> String {
    let mut lines = vec![
        format!("StayAwakeBot detected self-propagating worm indicators in {} and could not open a fix PR automatically (no write access to this repository).", code(slug, PLAIN_LIMIT)),
        String::new(),
        "## Indicators".into(),
        String::new(),
    ];
    let shown: Vec<&Finding> = confirmed_first(findings).into_iter().take(FINDINGS_SHOWN).collect();
    for finding in &shown {
        let severity = sanitized(finding.severity.name(), 20);
        lines.push(format!("- **[{severity}]** {} — {}", code(&finding.signature_id, PLAIN_LIMIT), safe_text::code(&finding_location(finding), PLAIN_LIMIT)));
    }
    if findings.len() > shown.len() {
        lines.extend([String::new(), left_out_line(findings.len() - shown.len())]);
    }
    lines.extend([
        String::new(),
        "A remediation has been generated. To apply it, grant the scanner repo + pull-request write access for an automated PR, or run `saw fix --pr` against a local clone to produce a patch.".into(),
        String::new(),
        "_Opened by StayAwakeBot Security. De-duplicated — re-runs won't open another._".into(),
    ]);
    lines.join("\n")
}

/// Build the de-duplicated notify issue.
pub fn issue_spec(owner: &str, name: &str, findings: &[Finding]) -> IssueSpec {
    IssueSpec {
        title: format!("StayAwakeBot: worm indicators detected in {owner}/{name}"),
        body: issue_body(&format!("{owner}/{name}"), findings),
        label: ISSUE_LABEL.into(),
    }
}
