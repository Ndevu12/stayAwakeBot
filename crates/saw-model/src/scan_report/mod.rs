//! What a scan found, held as main's `ScanReport` and `ScanResult` hold it, and what each says of
//! itself: the verdict, the counts and the `scan` document. The engine fills it and every writer of
//! scan output reads it, so the verdict and the counts are worked out here once.

mod counts;
pub mod dependency_actions;
mod result;
mod standing;

use serde::{Deserialize, Serialize};

use crate::documents::scan::{AllowlistRule, RunSummary, SCAN_SCHEMA_VERSION, ScanDocument, Severity};

pub use result::ScanResult;
pub use standing::{Standing, folder_and_path};

/// A whole scan run: when it was made and the result of each target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    pub generated_at: String,
    #[serde(default)]
    pub results: Vec<ScanResult>,
    /// The rules of the operator's allowlist that accepted nothing, none for a scan that did not read every target whole.
    #[serde(default)]
    pub unused_allowlist_rules: Vec<AllowlistRule>,
}

impl ScanReport {
    /// Tell whether any target is infected. Returns the answer.
    pub fn any_infected(&self) -> bool {
        self.results.iter().any(ScanResult::infected)
    }

    /// Tell whether any target is suspicious. Returns the answer.
    pub fn any_suspicious(&self) -> bool {
        self.results.iter().any(ScanResult::suspicious)
    }

    /// Tell whether any target holds residue. Returns the answer.
    pub fn any_residue(&self) -> bool {
        self.results.iter().any(ScanResult::residue)
    }

    /// Tell whether any target could not be scanned. Such a target has no verdict, so a gate fails
    /// closed on it. Returns the answer.
    pub fn any_error(&self) -> bool {
        self.results.iter().any(ScanResult::has_error)
    }

    /// Count the run: targets, each verdict, findings, critical and high findings, and advisories.
    /// Returns the counts.
    pub fn summary(&self) -> RunSummary {
        let findings = || self.results.iter().flat_map(|result| &result.findings);
        let of_severity = |severity: Severity| findings().filter(|finding| finding.severity == severity).count() as u64;
        RunSummary {
            targets: self.results.len() as u64,
            infected: self.results.iter().filter(|result| result.infected()).count() as u64,
            suspicious: self.results.iter().filter(|result| result.suspicious()).count() as u64,
            residue: self.results.iter().filter(|result| result.residue()).count() as u64,
            findings: findings().count() as u64,
            critical: of_severity(Severity::Critical),
            high: of_severity(Severity::High),
            advisories: self.results.iter().map(|result| result.advisories.len() as u64).sum(),
        }
    }

    /// Build the `scan` document every writer of scan output reads, as main's `to_payload` builds
    /// it. Returns the document.
    pub fn to_document(&self) -> ScanDocument {
        ScanDocument {
            schema_version: SCAN_SCHEMA_VERSION,
            generated_at: self.generated_at.clone(),
            summary: self.summary(),
            any_infected: self.any_infected(),
            any_suspicious: self.any_suspicious(),
            any_residue: self.any_residue(),
            any_error: self.any_error(),
            results: self.results.iter().map(ScanResult::to_document).collect(),
            unused_allowlist_rules: self.unused_allowlist_rules.clone(),
        }
    }
}
