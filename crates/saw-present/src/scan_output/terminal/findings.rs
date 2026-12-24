//! The terminal's sections on what was found: each flagged target's findings, then the advisories and what the allowlist accepts.

use saw_model::documents::scan::{Finding, ScanDocument, TargetResult};
use saw_model::signature_words::SignatureWords;
use saw_ui::icons::{DETAIL, INFO, META};
use saw_ui::palette::{severity_colour, status_colour};
use saw_ui::{LINE, paint, rule};
use saw_utils::safe_text::plain;

use super::TerminalLayout;
use crate::scan_output::allowlist::{accepted_lines, heading};
use crate::scan_output::base::beside_the_base;
use crate::scan_output::branches::{carried_by, discard_command};
use crate::scan_output::evidence::shown_evidence;
use crate::scan_output::location::location;
use crate::scan_output::order::label;
use crate::scan_output::safe::{FIELD_LIMIT, plain_text};
use crate::scan_output::words::what_it_is;

/// Write the findings of each flagged target, or a pointer to the full report without detail.
pub fn flagged(ordered: &[&TargetResult], words: &SignatureWords, layout: TerminalLayout) -> Vec<String> {
    let flagged: Vec<&TargetResult> =
        ordered.iter().copied().filter(|result| (result.infected || result.suspicious || result.residue) && !result.findings.is_empty()).collect();
    if flagged.is_empty() {
        return Vec::new();
    }
    if !layout.detail {
        let noun = if flagged.len() == 1 { "repository" } else { "repositories" };
        return vec![String::new(), format!("What was found in the {} flagged {noun} is in the full report named below.", flagged.len())];
    }
    let mut out = vec![String::new(), "Findings".to_string()];
    for result in flagged {
        let status = label(result);
        let total = result.summary.total;
        let target = plain(&result.target, FIELD_LIMIT);
        let head = format!("{target} — {status} {META} {total} finding(s)");
        let painted = paint(&target, status_colour(status), layout.color);
        out.extend([String::new(), format!("  {painted} — {status} {META} {total} finding(s)"), format!("  {}", rule(head.chars().count(), LINE))]);
        let tags: Vec<String> = result.findings.iter().map(|finding| format!("[{} {META} {}]", finding.severity.name(), finding.confidence.name())).collect();
        let width = tags.iter().map(|tag| tag.chars().count()).max().unwrap_or(0);
        for (finding, tag) in result.findings.iter().zip(&tags) {
            let colored = paint(&format!("{tag:<width$}"), tag_colour(finding.severity.name()), layout.color);
            let what = what_it_is(words, &finding.signature_id, &finding.category);
            out.push(format!("    {INFO} {colored}  {what}  —  {}", location(finding, plain)));
            if let Some(evidence) = evidence_of(finding) {
                out.push(format!("        found: {evidence}"));
            }
            if !finding.refs.is_empty() {
                let discard = format!("`{}`", plain_text(&discard_command(result), FIELD_LIMIT));
                out.push(format!("        {}", carried_by(&finding.refs, &discard, |branch| plain_text(branch, FIELD_LIMIT))));
            }
            out.extend(follow_ons(finding));
        }
    }
    out
}

/// Write the dependency advisories, each target's in turn, or a pointer to the full report without
/// detail.
pub fn advised(document: &ScanDocument, ordered: &[&TargetResult], words: &SignatureWords, layout: TerminalLayout) -> Vec<String> {
    let advised: Vec<&TargetResult> = ordered.iter().copied().filter(|result| !result.advisories.is_empty()).collect();
    if advised.is_empty() {
        return Vec::new();
    }
    let mut out = vec![String::new(), format!("Dependency advisories ({}) — informational; do not affect the verdict", document.summary.advisories)];
    if !layout.detail {
        out.push("Per-advisory detail is in the full report (path below).".to_string());
        return out;
    }
    for result in advised {
        let count = result.advisories.len();
        let noun = if count == 1 { "advisory" } else { "advisories" };
        out.extend([String::new(), format!("  {} — {count} {noun}", plain(&result.target, FIELD_LIMIT))]);
        for advisory in &result.advisories {
            let what = what_it_is(words, &advisory.signature_id, &advisory.category);
            out.push(format!("    {INFO} [{}]  {what}  —  {}", advisory.severity.name(), location(advisory, plain)));
            if let Some(evidence) = evidence_of(advisory) {
                out.push(format!("        {evidence}"));
            }
            out.extend(follow_ons(advisory));
        }
    }
    out
}

/// Write the findings the allowlist accepts, each target's in turn, or a pointer to the full report without detail.
pub fn accepted(document: &ScanDocument, ordered: &[&TargetResult], words: &SignatureWords, layout: TerminalLayout) -> Vec<String> {
    let Some(heading) = heading(document) else { return Vec::new() };
    let mut out = vec![String::new(), heading];
    if !layout.detail {
        out.push("Each one is in the full report (path below).".to_string());
        return out;
    }
    for result in ordered.iter().filter(|result| !result.accepted.is_empty()) {
        out.extend([String::new(), format!("  {}", plain(&result.target, FIELD_LIMIT))]);
        out.extend(accepted_lines(result, words, plain).iter().map(|line| format!("    {INFO} {line}")));
    }
    out
}

/// The colour of a finding's severity tag: main colours only critical, high and medium. Takes the
/// severity's name. Returns its colour, None for the rest.
fn tag_colour(severity: &str) -> Option<&'static str> {
    if matches!(severity, "critical" | "high" | "medium") { severity_colour(severity) } else { None }
}

/// Show a finding's evidence. Takes the finding. Returns it, None when the finding has none.
fn evidence_of(finding: &Finding) -> Option<String> {
    let evidence = finding.evidence.as_ref().filter(|evidence| !evidence.view().is_empty())?;
    Some(shown_evidence(evidence, finding.composed_evidence))
}

/// Write the base, the fix and the details lines a finding carries.
fn follow_ons(finding: &Finding) -> Vec<String> {
    let mut out: Vec<String> = beside_the_base(finding).map(|standing| format!("        {standing}")).into_iter().collect();
    if let Some(advice) = finding.fix_advice.as_ref().filter(|advice| !advice.view().is_empty()) {
        out.push(format!("        {DETAIL} fix: {}", plain(advice, FIELD_LIMIT)));
    }
    if let Some(reference) = finding.reference.as_deref().filter(|reference| !reference.is_empty()) {
        out.push(format!("        {DETAIL} details: {}", plain_text(reference, FIELD_LIMIT)));
    }
    out
}
