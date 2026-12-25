//! The counts of one target's findings, as main's `ScanResult.summary` gives them.

use saw_utils::json::ordered::Ordered;

use super::ScanResult;
use crate::documents::scan::{Severity, TargetSummary};

impl ScanResult {
    /// Name the most serious finding's severity. Returns it, None when nothing was found.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }

    /// Count the target's findings by severity, category and confidence, each in the order first
    /// found, and its advisories. Returns the counts.
    pub fn summary(&self) -> TargetSummary {
        let mut by_severity = Ordered(Vec::new());
        let mut by_category = Ordered(Vec::new());
        let mut by_confidence = Ordered(Vec::new());
        for finding in &self.findings {
            count(&mut by_severity, finding.severity.name());
            count(&mut by_category, &finding.category);
            count(&mut by_confidence, finding.confidence.name());
        }
        TargetSummary {
            total: self.findings.len() as u64,
            by_severity,
            by_category,
            by_confidence,
            max_severity: self.max_severity(),
            advisories: self.advisories.len() as u64,
        }
    }
}

/// Add one to a count. Takes the counts and the key.
fn count(counts: &mut Ordered<u64>, key: &str) {
    match counts.0.iter_mut().find(|(name, _)| name == key) {
        Some((_, total)) => *total += 1,
        None => counts.0.push((key.to_string(), 1)),
    }
}
