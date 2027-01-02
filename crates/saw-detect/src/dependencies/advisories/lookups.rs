//! Looks a package up in the store, as main's store does: malware by the signatures' known-bad lists
//! first and the database after, and every other advisory in the database.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::purl::Purl;
use crate::dependencies::versions::VersionError;
use crate::signatures::Signature;

use super::corpus::PackageKey;
use super::store::AdvisoryStore;

/// Why a package is flagged: the signature its finding is reported under, and for an advisory from
/// the database its id, its aliases as written, the first patched version to move to and its
/// severity.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub signature: Signature,
    pub osv_id: Option<SurrogateText>,
    pub aliases: Vec<Value>,
    pub fixed_version: Option<SurrogateText>,
    pub severity: Option<&'static str>,
}

impl AdvisoryStore {
    /// Find the malware advisory that flags a package: a signature's known-bad list first, then the
    /// database. Takes the package. Returns the advisory, None, or the exception loading the
    /// database or ordering a version raised.
    pub fn advisory_for(&mut self, purl: &Purl) -> Result<Option<Advisory>, VersionError> {
        if let Some(signature) = self.seeded(&purl.coordinate()) {
            return Ok(Some(Advisory { signature: signature.clone(), osv_id: None, aliases: Vec::new(), fixed_version: None, severity: None }));
        }
        let Some(signature) = self.corpus_signature().cloned() else { return Ok(None) };
        let package = PackageKey::of(purl);
        let Some(advisories) = self.advisories_of(&package)? else { return Ok(None) };
        Ok(advisories.malicious_match(&purl.version, &package.ecosystem)?.map(|record| Advisory {
            signature,
            osv_id: Some(record.id.clone()),
            aliases: record.aliases.clone(),
            fixed_version: None,
            severity: None,
        }))
    }

    /// List the advisories other than malware that affect a package. Takes the package. Returns
    /// them, empty unless a signature opts into them and the database is there, or the exception
    /// loading the database or ordering a version raised.
    pub fn vulnerabilities_for(&mut self, purl: &Purl) -> Result<Vec<Advisory>, VersionError> {
        let Some(signature) = self.vulnerability_signature().cloned() else { return Ok(Vec::new()) };
        let package = PackageKey::of(purl);
        let Some(advisories) = self.advisories_of(&package)? else { return Ok(Vec::new()) };
        let found = advisories.vulnerability_matches(&purl.version, &package.ecosystem)?;
        Ok(found
            .into_iter()
            .map(|matched| Advisory {
                signature: signature.clone(),
                osv_id: Some(matched.record.id.clone()),
                aliases: matched.record.aliases.clone(),
                fixed_version: matched.fixed,
                severity: Some(matched.record.severity),
            })
            .collect())
    }
}
