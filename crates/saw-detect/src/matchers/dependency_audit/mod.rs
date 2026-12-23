//! Audits the packages a project's manifests and lockfiles pin against the advisory database, as
//! main's dependency audit does: known-malicious packages always, the database's other advisories
//! when the scan lists them, the external auditors' vulnerabilities when the scan runs them, and a
//! note for each ecosystem left without a lockfile and for a database too old to trust.

pub(crate) mod errors;
mod external;
mod findings;
pub(crate) mod lockfiles_not_parsed;

use std::collections::HashSet;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::advisories::store::AdvisoryStore;
use crate::dependencies::advisories::{CacheStatus, Raised};
use crate::dependencies::resolvers::{RESOLVERS, Resolver, unaudited_ecosystems};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

use errors::{from_lockfile, from_raised, from_version};
use lockfiles_not_parsed::note_not_parsed;
pub use external::{Auditor, ExternalAuditors, ExternalFinding, InstalledAuditors, NoExternalAuditors, OsvScanner, Reported, auditors, osv_scanner_findings};

/// The most days old the database may be before a scan that lists advisories says so.
const ADVISORY_MAX_AGE_DAYS: i64 = 30;

/// Builds the store a scan matches against. Takes the signatures the matcher serves. Returns the
/// store, or the exception main raises building it.
pub type StoreFactory = Box<dyn Fn(&[Signature]) -> Result<AdvisoryStore, Raised>>;

/// The dependency audit.
pub struct DependencyAuditMatcher {
    store_factory: StoreFactory,
    external: Box<dyn ExternalAuditors>,
}

impl DependencyAuditMatcher {
    /// Build the audit with no external auditors. Takes the builder of the store each scan matches
    /// against. Returns the matcher.
    pub fn new(store_factory: StoreFactory) -> DependencyAuditMatcher {
        DependencyAuditMatcher { store_factory, external: Box::new(NoExternalAuditors) }
    }

    /// Give the audit the source of the external auditors' vulnerabilities. Takes it. Returns the
    /// matcher.
    pub fn with_external_auditors(self, external: Box<dyn ExternalAuditors>) -> DependencyAuditMatcher {
        DependencyAuditMatcher { external, ..self }
    }
}

/// What the scan of the lockfiles found, the advisories reported as their id and the package's `name@version`.
#[derive(Default)]
struct Audited {
    findings: Vec<MatchedFinding>,
    reported: Reported,
    /// The package types read.
    ecosystems: Vec<String>,
    /// The package types with a lockfile that did not parse.
    not_parsed: Vec<String>,
}

impl Matcher for DependencyAuditMatcher {
    fn handles(&self) -> &'static str {
        "dependency-audit"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let external_on = target.external_audit();
        let mut store = (self.store_factory)(signatures).map_err(from_raised)?;
        if store.is_empty().map_err(from_raised)? && !external_on {
            return Ok(Vec::new());
        }
        let advisories_on = target.dependency_advisories();
        let mut audited = Audited::default();
        if !store.is_empty().map_err(from_raised)? {
            audit_lockfiles(&mut store, target, advisories_on, &mut audited)?;
        }
        if external_on && !target.names_one_file() {
            if let Some(signature) = advisory_signature(signatures) {
                for found in self.external.findings(target.root_folder(), &audited.reported)? {
                    audited.findings.push(MatchedFinding { finding: findings::external(signature, &found)?, matched_text: None });
                }
            }
        } else if !store.is_empty().map_err(from_raised)? {
            let with_a_lockfile = [audited.ecosystems.as_slice(), &audited.not_parsed].concat();
            note_unaudited(target, &with_a_lockfile, &RESOLVERS);
            if advisories_on && !audited.ecosystems.is_empty() {
                note_stale_advisories(target, &store)?;
            }
        }
        Ok(audited.findings)
    }
}

/// Match every package the lockfiles pin. Takes the store, the folder, whether advisories other
/// than malware are listed, and what was found so far. Returns nothing, or why the scan stopped.
fn audit_lockfiles(store: &mut AdvisoryStore, target: &dyn Target, advisories_on: bool, audited: &mut Audited) -> Result<(), MatcherError> {
    let mut seen_malware = HashSet::new();
    let mut seen_advisories = HashSet::new();
    for resolver in RESOLVERS {
        let resolved = resolver.resolve(target).map_err(from_lockfile)?;
        note_not_parsed(target, &resolved.not_parsed);
        if !resolved.not_parsed.is_empty() {
            audited.not_parsed.push(resolver.ecosystem().to_string());
        }
        for dependency in resolved.dependencies {
            let coordinate = dependency.purl.coordinate();
            if !audited.ecosystems.contains(&dependency.purl.ecosystem) {
                audited.ecosystems.push(dependency.purl.ecosystem.clone());
            }
            if let Some(advisory) = store.advisory_for(&dependency.purl).map_err(from_version)? {
                if seen_malware.insert((dependency.source_path.clone(), coordinate)) {
                    audited.findings.push(MatchedFinding { finding: findings::malicious(&advisory, &dependency)?, matched_text: None });
                }
                continue;
            }
            if !advisories_on {
                continue;
            }
            for advisory in store.vulnerabilities_for(&dependency.purl).map_err(from_version)? {
                let id = advisory.osv_id.clone().unwrap_or(SurrogateText::Text(String::new()));
                if seen_advisories.insert((dependency.source_path.clone(), coordinate.clone(), id.clone())) {
                    audited.findings.push(MatchedFinding { finding: findings::vulnerable(&advisory, &dependency)?, matched_text: None });
                    audited.reported.insert((id, coordinate.clone()));
                }
            }
        }
    }
    Ok(())
}

/// Find the signature advisories other than malware are reported under. Takes the signatures.
/// Returns the first that opts into them, or None.
fn advisory_signature(signatures: &[Signature]) -> Option<&Signature> {
    signatures.iter().find(|signature| signature.get("advisory_corpus").is_some_and(|value| value.is_truthy()))
}

/// Note each ecosystem a first-party manifest declares that is not one of these with a lockfile.
fn note_unaudited(target: &dyn Target, ecosystems: &[String], resolvers: &[&dyn Resolver]) {
    if target.names_one_file() {
        return;
    }
    let read: Vec<&str> = ecosystems.iter().map(String::as_str).collect();
    for (_, label) in unaudited_ecosystems(&target.files(), &read, resolvers) {
        target.record_coverage_note(format!("A {label} project is here. If it declares dependencies, commit a lockfile so saw can audit them."));
    }
}

/// Note a database present but older than the days a scan trusts it for; a missing one is left to
/// `--require-db` and `saw db status`. Takes the folder and the store. Returns nothing, or why the
/// scan stopped.
fn note_stale_advisories(target: &dyn Target, store: &AdvisoryStore) -> Result<(), MatcherError> {
    let Some(status) = store.advisory_cache_status() else { return Ok(()) };
    let CacheStatus::Present(present) = status.map_err(from_raised)? else { return Ok(()) };
    match present.age_days {
        Some(age) if age > ADVISORY_MAX_AGE_DAYS => {
            target.record_coverage_note(format!(
                "The advisory data is {age} days old, so newer CVEs in these dependencies may not be flagged. Run `saw db update`."
            ));
        }
        _ => {}
    }
    Ok(())
}
