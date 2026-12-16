//! Runs osv-scanner over a folder and reads the vulnerabilities its JSON report names.

use std::path::Path;

use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::read_error::ReadErrorKind;

use crate::dependencies::advisories::osv_reading::advisory_severity;
use crate::dependencies::advisories::raised::Raised;
use crate::dependencies::advisories::values::{is_mapping, items_unless_false, mapping_or_none, text_of_field};
use crate::dependencies::ecosystems::canonical_ecosystem;

use super::ExternalFinding;
use super::installed::{Auditor, printed_text};

const NAME: &str = "osv-scanner";
const ARGUMENTS: [&str; 4] = ["--format", "json", "--recursive", "."];

/// Google's cross-ecosystem OSV auditor.
pub struct OsvScanner;

impl Auditor for OsvScanner {
    fn name(&self) -> &'static str {
        NAME
    }

    fn audit(&self, folder: &Path, programs: &dyn AuditorPrograms) -> Result<Vec<ExternalFinding>, Raised> {
        let argv: Vec<String> = std::iter::once(NAME).chain(ARGUMENTS).map(String::from).collect();
        match printed_text(programs, &argv, folder)? {
            Some(report) => osv_scanner_findings(&report),
            None => Ok(Vec::new()),
        }
    }
}

/// Read the vulnerabilities an osv-scanner JSON report names: none for text that is not JSON, the
/// exception main raises for a report of another shape.
pub fn osv_scanner_findings(report: &str) -> Result<Vec<ExternalFinding>, Raised> {
    let data = match loads(report) {
        Ok(data) => data,
        Err(error) if error.exception() == ReadErrorKind::JSONDecodeError => return Ok(Vec::new()),
        Err(error) => return Err(Raised::from_json(&error)),
    };
    let mut findings = Vec::new();
    for result in items_unless_false(field(&data, "results")?)? {
        let source = mapping_or_none(field(&result, "source")?)?;
        let path = text(source.as_ref().map(|source| source.get("path")));
        let file = path.rsplit('/').next().unwrap_or_default().to_string();
        for package in items_unless_false(result.get("packages"))? {
            findings.extend(package_findings(&package, &file)?);
        }
    }
    Ok(findings)
}

/// Read the vulnerabilities of one package entry found in a file, or the exception main raises
/// reading the entry.
fn package_findings(package: &Value, file: &str) -> Result<Vec<ExternalFinding>, Raised> {
    let info = mapping_or_none(field(package, "package")?)?;
    let named = |key: &str| text(info.as_ref().map(|info| info.get(key)));
    let (name, version) = (named("name"), named("version"));
    let ecosystem = canonical_ecosystem(&text_of_field(info.as_ref().and_then(|info| info.get("ecosystem")))).with_surrogates_replaced();
    if name.is_empty() || version.is_empty() {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    for vulnerability in items_unless_false(package.get("vulnerabilities"))? {
        let advisory_id = text(Some(field(&vulnerability, "id")?));
        if advisory_id.is_empty() {
            continue;
        }
        findings.push(ExternalFinding {
            ecosystem: ecosystem.clone(),
            package: name.clone(),
            version: version.clone(),
            advisory_id,
            severity: advisory_severity(&vulnerability)?.to_string(),
            source_tool: NAME.to_string(),
            source_path: file.to_string(),
        });
    }
    Ok(findings)
}

/// Read a field of a mapping, none when absent, or the AttributeError of reading a value that is
/// not a mapping.
fn field(value: &Value, key: &str) -> Result<Option<Value>, Raised> {
    if is_mapping(value) { Ok(value.get(key)) } else { Err(Raised::no_get(value)) }
}

/// Write a field read from a mapping the way `str(mapping.get(key, ""))` writes it, empty for no
/// mapping.
fn text(read: Option<Option<Value>>) -> String {
    text_of_field(read.flatten()).with_surrogates_replaced()
}
