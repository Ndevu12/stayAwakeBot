//! Writes the findings of a dependency audit: a known-malicious package, an advisory from the
//! database, and a vulnerability an external auditor reported, each with its fix and its link.

use saw_model::finding::Finding;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use crate::dependencies::advisories::Advisory;
use crate::dependencies::purl::ResolvedDependency;
use crate::dependencies::remediation::{DependencyFix, advisory_reference, external_advisory_fix, malware_fix, vulnerability_fix};
use crate::matchers::{FilePath, MatcherError, finding_of};
use crate::signatures::{Signature, severity_of};

use super::errors::{from_pattern, from_reference};
use super::external::ExternalFinding;

/// Write an advisory's id as the evidence cites it. Takes the id. Returns ` [id]`, each lone
/// surrogate kept, or nothing when the advisory has no id.
fn cited(osv_id: Option<&SurrogateText>) -> SurrogateText {
    match osv_id.filter(|id| !id.view().is_empty()) {
        Some(id) => joined([" [".into(), id.view(), "]".into()], ""),
        None => SurrogateText::Text(String::new()),
    }
}

/// Write the evidence of an advisory on a dependency. Takes the dependency, what it is flagged as
/// and the advisory's id. Returns `name@version — what [id] (source)`, each lone surrogate kept.
fn advisory_evidence(dependency: &ResolvedDependency, flagged_as: &str, osv_id: Option<&SurrogateText>) -> SurrogateText {
    joined([dependency.purl.coordinate().view(), flagged_as.into(), cited(osv_id).view(), " (".into(), dependency.source_name(), ")".into()], "")
}

/// Start a finding of a dependency audit with its fix. Takes the signature, the path, the evidence,
/// the fix and the advisory's link. Returns the finding.
fn with_fix(signature: &Signature, path: &FilePath, evidence: &SurrogateText, fix: DependencyFix, reference: Option<String>) -> Finding {
    let mut finding = finding_of(signature, path);
    finding.evidence = Some(evidence.clone());
    finding.vector = Some(signature.category());
    finding.fix_advice = Some(fix.advice);
    finding.dependency_state = Some(fix.state.to_string());
    finding.fix_command = fix.command;
    finding.package = Some(fix.package);
    finding.package_name = Some(fix.name);
    finding.reference = reference;
    finding.composed_evidence = true;
    finding
}

/// Write the finding of a known-malicious dependency. Takes the advisory and the dependency.
/// Returns the finding, or why it could not be written.
pub fn malicious(advisory: &Advisory, dependency: &ResolvedDependency) -> Result<Finding, MatcherError> {
    let purl = &dependency.purl;
    let fix = malware_fix(&purl.name, &purl.version, &purl.ecosystem).map_err(from_pattern)?;
    let reference = advisory_reference(advisory.osv_id.as_ref(), &advisory.aliases).map_err(from_reference)?;
    let evidence = advisory_evidence(dependency, " — known-malicious upstream package", advisory.osv_id.as_ref());
    Ok(with_fix(&advisory.signature, &dependency.source_path, &evidence, fix, reference))
}

/// Write the finding of an advisory on a dependency, at the advisory's severity and set apart from
/// the verdict. Takes the advisory and the dependency. Returns the finding, or why it could not be
/// written.
pub fn vulnerable(advisory: &Advisory, dependency: &ResolvedDependency) -> Result<Finding, MatcherError> {
    let purl = &dependency.purl;
    let fix = vulnerability_fix(&purl.ecosystem, &purl.name, &purl.version, advisory.fixed_version.as_ref()).map_err(from_pattern)?;
    let reference = advisory_reference(advisory.osv_id.as_ref(), &advisory.aliases).map_err(from_reference)?;
    let evidence = advisory_evidence(dependency, " — known security advisory", advisory.osv_id.as_ref());
    let mut finding = with_fix(&advisory.signature, &dependency.source_path, &evidence, fix, reference);
    finding.severity = match advisory.severity.filter(|severity| !severity.is_empty()) {
        Some(severity) => severity_of(Some(&Value::Text(severity.to_string()))),
        None => advisory.signature.severity(),
    };
    finding.advisory_only = true;
    finding.fixed_version = advisory.fixed_version.clone();
    Ok(finding)
}

/// Write the finding of a vulnerability an external auditor reported, naming the auditor. Takes the
/// signature of advisories and the vulnerability. Returns the finding, or why it could not be
/// written.
pub fn external(signature: &Signature, found: &ExternalFinding) -> Result<Finding, MatcherError> {
    let fix = external_advisory_fix(&found.package, &found.version, &found.advisory_id, &found.source_tool);
    let reference = advisory_reference(Some(&SurrogateText::Text(found.advisory_id.clone())), &[]).map_err(from_reference)?;
    let evidence = SurrogateText::Text(format!("{}@{} — {} (via {})", found.package, found.version, found.advisory_id, found.source_tool));
    let path = FilePath::of_text(if found.source_path.is_empty() { "." } else { found.source_path.as_str() });
    let mut finding = with_fix(signature, &path, &evidence, fix, reference);
    finding.severity = severity_of(Some(&Value::Text(found.severity.clone())));
    finding.advisory_only = true;
    Ok(finding)
}
