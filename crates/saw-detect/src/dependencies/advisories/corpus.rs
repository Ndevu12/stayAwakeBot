//! Indexes advisory records by package as main does: the advisories that affect every version of a
//! package, and those bounded by versions or ranges.

use std::collections::HashMap;
use std::rc::Rc;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::osv::{OsvAffected, OsvRange, OsvRecord};
use super::raised::Raised;
use super::values::is_text;

/// A package as the index keys it: its ecosystem as the ecosystem rule writes it, and its name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageKey {
    pub ecosystem: SurrogateText,
    pub name: SurrogateText,
}

/// An advisory bounded to some versions of a package: the affected entry that bounds it and the
/// advisory, without its affected packages.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundedAdvisory {
    pub affected: OsvAffected,
    pub record: Rc<OsvRecord>,
}

/// The advisories of the database, by package.
#[derive(Debug, Default)]
pub struct AdvisoryCorpus {
    whole: HashMap<PackageKey, Vec<Rc<OsvRecord>>>,
    bounded: HashMap<PackageKey, Vec<BoundedAdvisory>>,
}

impl AdvisoryCorpus {
    /// Index records. Takes them and the rule that writes an advisory's ecosystem as the index keys
    /// it. Returns the index, or the ValueError of a range event that is not a pair.
    pub fn from_records(records: impl IntoIterator<Item = OsvRecord>, ecosystem_key: &dyn Fn(&SurrogateText) -> SurrogateText) -> Result<AdvisoryCorpus, Raised> {
        let mut builder = CorpusBuilder::new(ecosystem_key);
        for record in records {
            builder.add(record)?;
        }
        Ok(builder.finish())
    }

    /// List the advisories that affect every version of a package, in the order read. Takes the
    /// package. Returns them, each without its affected packages.
    pub fn whole_package(&self, package: &PackageKey) -> &[Rc<OsvRecord>] {
        self.whole.get(package).map_or(&[], Vec::as_slice)
    }

    /// List the advisories bounded to some versions of a package, in the order read. Takes the
    /// package. Returns them.
    pub fn bounded(&self, package: &PackageKey) -> &[BoundedAdvisory] {
        self.bounded.get(package).map_or(&[], Vec::as_slice)
    }

    /// List every package with an advisory that affects all its versions. Returns each with its
    /// advisories, in no order.
    pub fn whole_packages(&self) -> impl Iterator<Item = (&PackageKey, &[Rc<OsvRecord>])> {
        self.whole.iter().map(|(package, records)| (package, records.as_slice()))
    }

    /// List every package with a bounded advisory. Returns each with its advisories, in no order.
    pub fn bounded_packages(&self) -> impl Iterator<Item = (&PackageKey, &[BoundedAdvisory])> {
        self.bounded.iter().map(|(package, advisories)| (package, advisories.as_slice()))
    }

    /// Tell whether the index holds no advisory. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.whole.is_empty() && self.bounded.is_empty()
    }
}

/// An index being built one record at a time, as records stream from the database.
pub struct CorpusBuilder<'a> {
    corpus: AdvisoryCorpus,
    ecosystem_key: &'a dyn Fn(&SurrogateText) -> SurrogateText,
}

impl<'a> CorpusBuilder<'a> {
    /// Start an empty index. Takes the rule that writes an advisory's ecosystem as the index keys it.
    /// Returns the builder.
    pub fn new(ecosystem_key: &'a dyn Fn(&SurrogateText) -> SurrogateText) -> CorpusBuilder<'a> {
        CorpusBuilder { corpus: AdvisoryCorpus::default(), ecosystem_key }
    }

    /// Add a record under each package it names. Takes the record. Returns nothing, or the
    /// ValueError of a range event that is not a pair.
    pub fn add(&mut self, mut record: OsvRecord) -> Result<(), Raised> {
        let affected = std::mem::take(&mut record.affected);
        let record = Rc::new(record);
        for entry in affected {
            let package = PackageKey { ecosystem: (self.ecosystem_key)(&entry.ecosystem), name: entry.name.clone() };
            if covers_all_versions(&entry)? {
                self.corpus.whole.entry(package).or_default().push(Rc::clone(&record));
            } else {
                self.corpus.bounded.entry(package).or_default().push(BoundedAdvisory { affected: entry, record: Rc::clone(&record) });
            }
        }
        Ok(())
    }

    /// Add every record another builder holds after the ones this one holds, as adding them here
    /// one at a time would have. Takes the other builder.
    pub fn absorb(&mut self, other: CorpusBuilder<'_>) {
        for (package, records) in other.corpus.whole {
            self.corpus.whole.entry(package).or_default().extend(records);
        }
        for (package, advisories) in other.corpus.bounded {
            self.corpus.bounded.entry(package).or_default().extend(advisories);
        }
    }

    /// Finish the index. Returns it.
    pub fn finish(self) -> AdvisoryCorpus {
        self.corpus
    }
}

/// Tell whether an affected entry means every version: no explicit version and a range that opens
/// at "0" and never closes. Takes the entry. Returns the answer, or the ValueError of unpacking an
/// event that is not a pair.
fn covers_all_versions(entry: &OsvAffected) -> Result<bool, Raised> {
    if !entry.versions.is_empty() {
        return Ok(false);
    }
    for range in &entry.ranges {
        if opens_at_zero_and_never_closes(range)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn opens_at_zero_and_never_closes(range: &OsvRange) -> Result<bool, Raised> {
    for event in &range.events {
        match event.len() {
            2 => {}
            count if count < 2 => return Err(Raised::new("ValueError", format!("not enough values to unpack (expected 2, got {count})"))),
            count => return Err(Raised::new("ValueError", format!("too many values to unpack (expected 2, got {count})"))),
        }
    }
    Ok(matches!(range.events.as_slice(), [only] if is_text(&only[0], "introduced") && is_text(&only[1], "0")))
}
