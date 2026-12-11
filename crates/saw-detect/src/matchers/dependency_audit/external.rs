//! The seam for the auditors `-x/--external` runs: the vulnerabilities they report, and the source a
//! scan takes them from, which reports none unless one is given.

use std::collections::HashSet;

use saw_utils::encodings::surrogate_text::SurrogateText;

/// A vulnerability an external auditor reported: the package, its version, the advisory, its
/// severity, the auditor, and the file it was found in, empty when the auditor names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalFinding {
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub advisory_id: String,
    pub severity: String,
    pub source_tool: String,
    pub source_path: String,
}

impl ExternalFinding {
    /// Return the key a vulnerability already reported is known by: the advisory id and the package
    /// as `name@version`. Returns it.
    pub fn key(&self) -> (SurrogateText, SurrogateText) {
        (SurrogateText::Text(self.advisory_id.clone()), SurrogateText::Text(format!("{}@{}", self.package, self.version)))
    }
}

/// Where a scan takes the external auditors' vulnerabilities from.
pub trait ExternalAuditors {
    /// Run the auditors over the scanned folder. Takes the advisories already reported, each as its
    /// id, empty when it has none, and the package as `name@version`. Returns the vulnerabilities
    /// not among them, each once.
    fn findings(&self, already_reported: &HashSet<(SurrogateText, SurrogateText)>) -> Vec<ExternalFinding>;
}

/// The source a scan has when no auditor is given: it reports nothing.
pub struct NoExternalAuditors;

impl ExternalAuditors for NoExternalAuditors {
    fn findings(&self, _already_reported: &HashSet<(SurrogateText, SurrogateText)>) -> Vec<ExternalFinding> {
        Vec::new()
    }
}
