//! Finds the advisories of the index that affect one version of a package, as main's corpus does:
//! the first malware advisory, and every other advisory with the first patched version to move to.

use std::rc::Rc;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::ecosystems::canonical_ecosystem;
use crate::dependencies::purl::Purl;
use crate::dependencies::versions::{VersionError, fixed_version_for, version_in_any_range};

use super::corpus::{AdvisoryCorpus, BoundedAdvisory, PackageKey};
use super::osv::OsvRecord;

/// An advisory that affects a package, with the first patched version to move to, None when the
/// advisory names no fix.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvisoryMatch {
    pub record: Rc<OsvRecord>,
    pub fixed: Option<SurrogateText>,
}

/// Tell whether a bounded advisory affects a version: named among its versions, or inside one of its
/// ranges. Takes the advisory, the version and the package type. Returns the answer, or the error
/// main raises ordering the version.
fn affects(advisory: &BoundedAdvisory, version: &SurrogateText, ecosystem: &SurrogateText) -> Result<bool, VersionError> {
    Ok(advisory.affected.versions.contains(version) || version_in_any_range(version, &advisory.affected.ranges, ecosystem)?)
}

impl AdvisoryCorpus {
    /// Find the first malware advisory that affects a package's version, whole-package ones first.
    /// Takes the package. Returns the advisory, None, or the error main raises ordering the version.
    pub fn malicious_match(&self, purl: &Purl) -> Result<Option<Rc<OsvRecord>>, VersionError> {
        let ecosystem = canonical_ecosystem(&SurrogateText::Text(purl.ecosystem.clone()));
        let package = PackageKey { ecosystem: ecosystem.clone(), name: purl.name.clone() };
        if let Some(record) = self.whole_package(&package).iter().find(|record| record.malicious) {
            return Ok(Some(Rc::clone(record)));
        }
        for advisory in self.bounded(&package) {
            if advisory.record.malicious && affects(advisory, &purl.version, &ecosystem)? {
                return Ok(Some(Rc::clone(&advisory.record)));
            }
        }
        Ok(None)
    }

    /// List every advisory other than malware that affects a package's version, whole-package ones
    /// first, each in the order read. Takes the package. Returns each with the first patched version
    /// above the package's, or the error main raises ordering a version.
    pub fn vulnerability_matches(&self, purl: &Purl) -> Result<Vec<AdvisoryMatch>, VersionError> {
        let ecosystem = canonical_ecosystem(&SurrogateText::Text(purl.ecosystem.clone()));
        let package = PackageKey { ecosystem: ecosystem.clone(), name: purl.name.clone() };
        let whole = self.whole_package(&package).iter().filter(|record| !record.malicious);
        let mut found: Vec<AdvisoryMatch> = whole.map(|record| AdvisoryMatch { record: Rc::clone(record), fixed: None }).collect();
        for advisory in self.bounded(&package) {
            if !advisory.record.malicious && affects(advisory, &purl.version, &ecosystem)? {
                let fixed = fixed_version_for(&purl.version, &advisory.affected.ranges, &ecosystem)?;
                found.push(AdvisoryMatch { record: Rc::clone(&advisory.record), fixed });
            }
        }
        Ok(found)
    }
}
