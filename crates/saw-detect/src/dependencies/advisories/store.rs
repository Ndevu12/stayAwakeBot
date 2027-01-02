//! Holds what the dependency audit matches against, as main's advisory store does: the known-bad
//! packages the signatures list, the signatures that opt into the database, and the database
//! itself, loaded only when a package must be looked up in it.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::signatures::Signature;

use super::corpus::{AdvisoryCorpus, PackageAdvisories, PackageKey};
use super::raised::Raised;
use super::values::{items_unless_false, stripped};

/// Loads the advisory index when first needed, shared with every other store that loaded it.
pub type CorpusLoader = Box<dyn FnMut() -> Result<Option<Arc<AdvisoryCorpus>>, Raised>>;
/// Tells how many whole days old the database is, None without one or without a date.
pub type AgeReader = Box<dyn Fn() -> Result<Option<i64>, Raised>>;
/// Builds the store a scan matches against, from the signatures the audit serves.
pub type StoreFactory = Box<dyn Fn(&[Signature]) -> Result<AdvisoryStore, Raised>>;

enum Loaded {
    NotYet,
    Done(Option<Arc<AdvisoryCorpus>>),
}

/// The advisories a dependency audit matches packages against.
pub struct AdvisoryStore {
    seeded: HashMap<SurrogateText, Signature>,
    corpus_signature: Option<Signature>,
    vulnerability_signature: Option<Signature>,
    loader: Option<CorpusLoader>,
    age: Option<AgeReader>,
    loaded: Loaded,
    read: HashMap<PackageKey, Rc<PackageAdvisories>>,
}

impl AdvisoryStore {
    /// Build the store a scan uses, or give the TypeError of a `known_bad` list that cannot be iterated.
    /// The loader serves a signature that opts into the database, the age one that opts into `advisory_corpus`.
    pub fn new(signatures: &[Signature], loader: CorpusLoader, age: AgeReader) -> Result<AdvisoryStore, Raised> {
        let opting_in = |field: &str| signatures.iter().find(|signature| signature.get(field).is_some_and(|value| value.is_truthy())).cloned();
        let corpus_signature = opting_in("corpus");
        let vulnerability_signature = opting_in("advisory_corpus");
        let uses_database = corpus_signature.is_some() || vulnerability_signature.is_some();
        Ok(AdvisoryStore {
            seeded: seeded_coordinates(signatures)?,
            loader: uses_database.then_some(loader),
            age: vulnerability_signature.is_some().then_some(age),
            corpus_signature,
            vulnerability_signature,
            loaded: Loaded::NotYet,
            read: HashMap::new(),
        })
    }

    /// Return the signature whose known-bad list names a package. Takes the package's
    /// `name@version`. Returns the signature, or None.
    pub fn seeded(&self, coordinate: &SurrogateText) -> Option<&Signature> {
        self.seeded.get(coordinate)
    }

    /// Return the signature malware found in the database is reported under. Returns it, or None.
    pub fn corpus_signature(&self) -> Option<&Signature> {
        self.corpus_signature.as_ref()
    }

    /// Return the signature other advisories found in the database are reported under. Returns
    /// it, or None.
    pub fn vulnerability_signature(&self) -> Option<&Signature> {
        self.vulnerability_signature.as_ref()
    }

    /// Return the advisory index, loading it on first use. Returns it, None when no signature opts
    /// into the database or there is none, or the exception loading raised, which a later call
    /// raises again.
    pub fn corpus(&mut self) -> Result<Option<&AdvisoryCorpus>, Raised> {
        if let Loaded::NotYet = self.loaded {
            let corpus = match self.loader.as_mut() {
                Some(load) => load()?,
                None => None,
            };
            self.loaded = Loaded::Done(corpus);
        }
        match &self.loaded {
            Loaded::Done(corpus) => Ok(corpus.as_deref()),
            Loaded::NotYet => Ok(None),
        }
    }

    /// Give the advisories that name a package, its records read once, or None without a database.
    pub fn advisories_of(&mut self, package: &PackageKey) -> Result<Option<Rc<PackageAdvisories>>, Raised> {
        if let Some(read) = self.read.get(package) {
            return Ok(Some(Rc::clone(read)));
        }
        let Some(corpus) = self.corpus()? else { return Ok(None) };
        let advisories = Rc::new(corpus.advisories_of(package)?);
        self.read.insert(package.clone(), Rc::clone(&advisories));
        Ok(Some(advisories))
    }

    /// Tell whether there is nothing to match against, loading the index only when no signature
    /// lists a known-bad package. Returns the answer, or the exception loading raised.
    pub fn is_empty(&mut self) -> Result<bool, Raised> {
        if !self.seeded.is_empty() {
            return Ok(false);
        }
        Ok(self.corpus()?.is_none_or(AdvisoryCorpus::is_empty))
    }

    /// Tell how many whole days old the database is, None without one or when no signature opts into
    /// `advisory_corpus`.
    pub fn database_age(&self) -> Result<Option<i64>, Raised> {
        self.age.as_ref().map_or(Ok(None), |age| age())
    }
}

/// Index the known-bad packages the signatures list, each written `name@version` with a version
/// after any leading scope. Takes the signatures. Returns each package with the last signature
/// listing it, or the TypeError of a `known_bad` field that cannot be iterated.
fn seeded_coordinates(signatures: &[Signature]) -> Result<HashMap<SurrogateText, Signature>, Raised> {
    let mut seeded = HashMap::new();
    for signature in signatures {
        for entry in items_unless_false(signature.get("known_bad").cloned())? {
            let Some(text) = entry.to_surrogate_text() else { continue };
            let coordinate = stripped(&text);
            let points = coordinate.code_points();
            if points.iter().rposition(|point| *point == u32::from('@')).is_some_and(|at| at > 0) {
                seeded.insert(coordinate, signature.clone());
            }
        }
    }
    Ok(seeded)
}
