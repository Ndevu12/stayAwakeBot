//! Runs each installed external auditor over a scanned folder and keeps each vulnerability once,
//! leaving out those the scan already reported.

use std::path::Path;
use std::sync::Arc;

use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::encodings::utf8::decode_error_text;

use crate::dependencies::advisories::raised::Raised;
use crate::matchers::MatcherError;
use crate::matchers::dependency_audit::errors::from_raised;

use super::osv_scanner::OsvScanner;
use super::{ExternalAuditors, ExternalFinding, Reported};

/// The error of a target with no folder on disk for the auditors to run in.
const NO_FOLDER: &str = "the external auditors run only over a folder on disk";

/// One external auditor: the program it starts and how its report is read.
pub trait Auditor: Send + Sync {
    /// Name the program PATH finds it by.
    fn name(&self) -> &'static str;

    /// Run the auditor over a folder through what starts it and read the vulnerabilities its report
    /// names, or the exception main raises reading the report.
    fn audit(&self, folder: &Path, programs: &dyn AuditorPrograms) -> Result<Vec<ExternalFinding>, Raised>;
}

/// Return every auditor `-x/--external` runs, in main's order.
pub fn auditors() -> Vec<Box<dyn Auditor>> {
    vec![Box::new(OsvScanner)]
}

/// The auditors installed on a machine, each run when PATH finds its program.
pub struct InstalledAuditors {
    programs: Arc<dyn AuditorPrograms>,
    auditors: Vec<Box<dyn Auditor>>,
}

impl InstalledAuditors {
    /// Build the source from what starts the auditors and the auditors to run.
    pub fn new(programs: Arc<dyn AuditorPrograms>, auditors: Vec<Box<dyn Auditor>>) -> InstalledAuditors {
        InstalledAuditors { programs, auditors }
    }
}

impl ExternalAuditors for InstalledAuditors {
    fn findings(&self, folder: Option<&Path>, already_reported: &Reported) -> Result<Vec<ExternalFinding>, MatcherError> {
        let Some(folder) = folder else { return Err(MatcherError::Unscannable(NO_FOLDER.to_string())) };
        let mut reported = already_reported.clone();
        let mut found = Vec::new();
        for auditor in self.auditors.iter().filter(|auditor| self.programs.installed(auditor.name())) {
            if self.programs.inside(auditor.name(), folder) {
                return Err(MatcherError::Unscannable(format!("{} was not run: it is inside the scanned folder", auditor.name())));
            }
            for finding in auditor.audit(folder, self.programs.as_ref()).map_err(from_raised)? {
                if reported.insert(finding.key()) {
                    found.push(finding);
                }
            }
        }
        Ok(found)
    }
}

/// Run an auditor's command in a folder and read its standard output as text: none for no output,
/// the UnicodeDecodeError main raises for output that is not UTF-8.
pub fn printed_text(programs: &dyn AuditorPrograms, argv: &[String], folder: &Path) -> Result<Option<String>, Raised> {
    let Some(bytes) = programs.printed(argv, folder).filter(|bytes| !bytes.is_empty()) else { return Ok(None) };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|error| Raised::new("UnicodeDecodeError", decode_error_text(error.as_bytes()).unwrap_or_default()))
}
