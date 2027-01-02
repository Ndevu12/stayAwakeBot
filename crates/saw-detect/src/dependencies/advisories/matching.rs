//! Finds the advisories of the index that affect one version of a package, as main's corpus does:
//! the first malware advisory, and every other advisory with the first patched version to move to.

use std::rc::Rc;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::versions::{VersionError, fixed_version_for, version_in_any_range};

use super::corpus::{BoundedAdvisory, PackageAdvisories};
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

impl PackageAdvisories {
    /// Find the first malware advisory that affects a version, the ones for every version first, or
    /// give the error of ordering the version.
    pub fn malicious_match(&self, version: &SurrogateText, ecosystem: &SurrogateText) -> Result<Option<Rc<OsvRecord>>, VersionError> {
        if let Some(record) = self.whole.iter().find(|record| record.malicious) {
            return Ok(Some(Rc::clone(record)));
        }
        for advisory in &self.bounded {
            if advisory.record.malicious && affects(advisory, version, ecosystem)? {
                return Ok(Some(Rc::clone(&advisory.record)));
            }
        }
        Ok(None)
    }

    /// List every advisory other than malware that affects a version, the ones for every version
    /// first, each with the first patched version above it, or give the error of ordering a version.
    pub fn vulnerability_matches(&self, version: &SurrogateText, ecosystem: &SurrogateText) -> Result<Vec<AdvisoryMatch>, VersionError> {
        let whole = self.whole.iter().filter(|record| !record.malicious);
        let mut found: Vec<AdvisoryMatch> = whole.map(|record| AdvisoryMatch { record: Rc::clone(record), fixed: None }).collect();
        for advisory in &self.bounded {
            if !advisory.record.malicious && affects(advisory, version, ecosystem)? {
                let fixed = fixed_version_for(version, &advisory.affected.ranges, ecosystem)?;
                found.push(AdvisoryMatch { record: Rc::clone(&advisory.record), fixed });
            }
        }
        Ok(found)
    }
}
