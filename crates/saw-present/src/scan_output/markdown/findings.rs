//! The kept report's sections on what was found: every target's findings, then the advisories and what the allowlist accepts.

use saw_model::documents::scan::{Finding, ScanDocument, TargetResult};
use saw_model::signature_words::SignatureWords;
use saw_ui::icons::META;
use saw_utils::safe_text::code;

use crate::scan_output::allowlist::{accepted_lines, heading};
use crate::scan_output::base::beside_the_base;
use crate::scan_output::branches::{carried_by, discard_command};
use crate::scan_output::location::location;
use crate::scan_output::redaction::fingerprint;
use crate::scan_output::safe::{FIELD_LIMIT, markdown_link};
use crate::scan_output::words::described;

/// Write the findings of each target that has any, or say why none are listed.
pub fn found(document: &ScanDocument, ordered: &[&TargetResult], words: &SignatureWords) -> Vec<String> {
    let mut out = vec![String::new(), "## Findings".to_string(), String::new()];
    let with_findings: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !result.findings.is_empty()).collect();
    for result in &with_findings {
        out.push(format!("### {}", code(&result.target, FIELD_LIMIT)));
        for finding in &result.findings {
            out.push(format!("- **[{} {META} {}]** `{}` — {}", finding.severity.name(), finding.confidence.name(), finding.signature_id, location(finding, code)));
            out.push(format!("  - {}", described(words, &finding.signature_id, &finding.category, &finding.description)));
            out.extend(evidence_line(finding));
            if !finding.refs.is_empty() {
                let discard = code(&discard_command(result).as_str().into(), FIELD_LIMIT);
                out.push(format!("  - {}", carried_by(&finding.refs, &discard, |branch| code(&branch.into(), FIELD_LIMIT))));
            }
            out.extend(follow_ons(finding));
        }
        out.push(String::new());
    }
    if with_findings.is_empty() {
        let unread = document.unread_targets();
        out.push(if document.results.is_empty() {
            "_No targets scanned._".to_string()
        } else if unread > 0 {
            format!("_No findings in what was read; {unread} target(s) could not be scanned and are not clean._")
        } else if document.fully_clean() {
            "_No findings — all scanned targets are clean._".to_string()
        } else {
            "_No findings listed._".to_string()
        });
    }
    out
}

/// Write the dependency advisories of each target that has any.
pub fn advised(ordered: &[&TargetResult], words: &SignatureWords) -> Vec<String> {
    let advised: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !result.advisories.is_empty()).collect();
    if advised.is_empty() {
        return Vec::new();
    }
    let mut out = vec![
        String::new(),
        "## Dependency advisories".to_string(),
        String::new(),
        "_Informational (ordinary CVEs on declared dependencies). These do **not** affect the verdict and never gate a scan._".to_string(),
        String::new(),
    ];
    for result in advised {
        out.push(format!("### {}", code(&result.target, FIELD_LIMIT)));
        for advisory in &result.advisories {
            out.push(format!("- **[{}]** `{}` — {}", advisory.severity.name(), advisory.signature_id, location(advisory, code)));
            out.push(format!("  - {}", described(words, &advisory.signature_id, &advisory.category, &advisory.description)));
            out.extend(evidence_line(advisory));
            out.extend(follow_ons(advisory));
        }
        out.push(String::new());
    }
    out
}

/// Write the weaknesses of each target that has any: ways in to close by hand, beside the verdict.
pub fn weaknesses(ordered: &[&TargetResult], words: &SignatureWords) -> Vec<String> {
    let weak: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !result.weaknesses.is_empty()).collect();
    if weak.is_empty() {
        return Vec::new();
    }
    let mut out = vec![String::new(), "## Weaknesses".to_string(), String::new(), "_Ways in to close by hand. These do **not** affect the verdict._".to_string(), String::new()];
    for result in weak {
        out.push(format!("### {}", code(&result.target, FIELD_LIMIT)));
        for weakness in &result.weaknesses {
            out.push(format!("- **[{}]** `{}` — {}", weakness.severity.name(), weakness.signature_id, location(weakness, code)));
            out.push(format!("  - {}", described(words, &weakness.signature_id, &weakness.category, &weakness.description)));
        }
        out.push(String::new());
    }
    out
}

/// Write the findings the allowlist accepts, each target's in turn.
pub fn accepted(document: &ScanDocument, ordered: &[&TargetResult], words: &SignatureWords) -> Vec<String> {
    let Some(heading) = heading(document) else { return Vec::new() };
    let mut out = vec![String::new(), format!("## {heading}"), String::new()];
    for result in ordered.iter().filter(|result| !result.accepted.is_empty()) {
        out.push(format!("### {}", code(&result.target, FIELD_LIMIT)));
        out.extend(accepted_lines(result, words, code).iter().map(|line| format!("- {line}")));
        out.push(String::new());
    }
    out
}

/// Write a finding's evidence, fingerprinted. Takes the finding. Returns the line, none without
/// evidence.
fn evidence_line(finding: &Finding) -> Option<String> {
    let evidence = finding.evidence.as_ref().filter(|evidence| !evidence.view().is_empty())?;
    Some(format!("  - evidence: {}", code(&fingerprint(evidence).shown().into(), FIELD_LIMIT)))
}

/// Write the base, the fix and the details lines a finding carries.
fn follow_ons(finding: &Finding) -> Vec<String> {
    let mut out: Vec<String> = beside_the_base(finding).map(|standing| format!("  - {standing}")).into_iter().collect();
    if let Some(advice) = finding.fix_advice.as_ref().filter(|advice| !advice.view().is_empty()) {
        out.push(format!("  - **fix:** {}", code(advice, FIELD_LIMIT)));
    }
    if let Some(reference) = finding.reference.as_deref().filter(|reference| !reference.is_empty()) {
        out.push(format!("  - details: {}", markdown_link(reference)));
    }
    out
}
