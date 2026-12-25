//! The seam for the auditors `-x/--external` runs: the vulnerabilities they report, and the source a
//! scan takes them from, which reports none unless one is given.

mod installed;
mod osv_scanner;

use std::collections::HashSet;
use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::matchers::MatcherError;

pub use installed::{Auditor, InstalledAuditors, auditors};
pub use osv_scanner::{OsvScanner, osv_scanner_findings};

/// The advisories a scan already reported, each as its id and the package as `name@version`.
pub type Reported = HashSet<(SurrogateText, SurrogateText)>;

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
    /// Run the auditors over the scanned folder on disk, none for a target held elsewhere, and give
    /// each vulnerability once, leaving out the advisories already reported, or why the scan stopped.
    fn findings(&self, folder: Option<&Path>, already_reported: &Reported) -> Result<Vec<ExternalFinding>, MatcherError>;
}

/// The source a scan has when no auditor is given: it reports nothing.
pub struct NoExternalAuditors;

impl ExternalAuditors for NoExternalAuditors {
    fn findings(&self, _folder: Option<&Path>, _already_reported: &Reported) -> Result<Vec<ExternalFinding>, MatcherError> {
        Ok(Vec::new())
    }
}
