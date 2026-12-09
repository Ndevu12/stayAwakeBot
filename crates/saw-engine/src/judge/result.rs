//! Builds the per-target result main prints from a judgement.

use saw_model::documents::scan::{Confidence, Finding, Severity, TargetResult, TargetSummary, Verdict};
use saw_model::judgement::Source;
use saw_utils::json::ordered::Ordered;

use super::Judgement;

impl From<&Judgement> for TargetResult {
    /// Build the result main prints for one target. Takes the judgement. Returns the result:
    /// findings say when they went in, advisories and informational findings do not.
    fn from(judgement: &Judgement) -> TargetResult {
        let verdict = judgement.verdict();
        let undated = |found: &[Finding]| found.iter().map(|finding| Finding { went_in: None, ..finding.clone() }).collect();
        TargetResult {
            target: judgement.target.clone(),
            source: match judgement.source {
                Source::Local => "local",
                Source::Remote => "remote",
            }
            .to_string(),
            verdict,
            infected: verdict == Verdict::Infected,
            suspicious: verdict == Verdict::Suspicious,
            residue: verdict == Verdict::Residue,
            error: judgement.error(),
            summary: summary_of(judgement),
            findings: judgement.findings.iter().map(|finding| Finding { went_in: Some(finding.went_in.clone().flatten()), ..finding.clone() }).collect(),
            advisories: undated(&judgement.advisories),
            notes: judgement.notes.clone(),
            informational: undated(&judgement.informational),
            stored_payload: judgement.stored_payload.clone().filter(|stored| !stored.is_empty()),
        }
    }
}

fn summary_of(judgement: &Judgement) -> TargetSummary {
    let mut by_severity = Ordered(Vec::new());
    let mut by_category = Ordered(Vec::new());
    let mut by_confidence = Ordered(Vec::new());
    for finding in &judgement.findings {
        count(&mut by_severity, severity_name(finding.severity));
        count(&mut by_category, &finding.category);
        count(&mut by_confidence, confidence_name(finding.confidence));
    }
    TargetSummary {
        total: judgement.findings.len() as u64,
        by_severity,
        by_category,
        by_confidence,
        max_severity: judgement.findings.iter().map(|finding| finding.severity).max(),
        advisories: judgement.advisories.len() as u64,
    }
}

fn count(counts: &mut Ordered<u64>, key: &str) {
    match counts.0.iter_mut().find(|(name, _)| name == key) {
        Some((_, total)) => *total += 1,
        None => counts.0.push((key.to_string(), 1)),
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn confidence_name(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Confirmed => "confirmed",
        Confidence::Heuristic => "heuristic",
        Confidence::Residue => "residue",
        Confidence::Informational => "informational",
    }
}
