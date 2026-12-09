//! The `scan` document: what `saw scan --json` prints.

use serde::{Deserialize, Serialize};

use saw_utils::json::ordered::Ordered;

pub use crate::finding::{Confidence, Finding, Remediation, Severity};
use crate::judgement::{Judgement, Source};

/// The schema version the `scan` document is written in.
pub const SCAN_SCHEMA_VERSION: u32 = 1;

/// One target's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Residue,
    Suspicious,
    Infected,
}

/// The counts for one target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSummary {
    pub total: u64,
    pub by_severity: Ordered<u64>,
    pub by_category: Ordered<u64>,
    pub by_confidence: Ordered<u64>,
    pub max_severity: Option<Severity>,
    pub advisories: u64,
}

/// What saw found in one target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetResult {
    pub target: String,
    pub source: String,
    pub verdict: Verdict,
    pub infected: bool,
    pub suspicious: bool,
    pub residue: bool,
    pub error: Option<String>,
    pub summary: TargetSummary,
    pub findings: Vec<Finding>,
    pub advisories: Vec<Finding>,
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub informational: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_payload: Option<String>,
}

/// The counts for the whole run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSummary {
    pub targets: u64,
    pub infected: u64,
    pub suspicious: u64,
    pub residue: u64,
    pub findings: u64,
    pub critical: u64,
    pub high: u64,
    pub advisories: u64,
}

/// The whole `scan` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanDocument {
    pub schema_version: u32,
    pub generated_at: String,
    pub summary: RunSummary,
    pub any_infected: bool,
    pub any_suspicious: bool,
    pub any_residue: bool,
    pub any_error: bool,
    pub results: Vec<TargetResult>,
}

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
