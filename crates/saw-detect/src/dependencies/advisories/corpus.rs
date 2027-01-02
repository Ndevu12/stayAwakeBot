//! Keeps the checked text of the database's records files and an index from each package to the lines that name it.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::ecosystems::canonical_ecosystem;
use crate::dependencies::purl::Purl;

use super::osv::{OsvAffected, OsvRange, OsvRecord};
use super::raised::Raised;
use super::stored_line::{StoredLine, record_of_line};
use super::values::is_text;

/// A package as the index keys it: its package type, which an advisory's ecosystem maps to, and its
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageKey {
    pub ecosystem: SurrogateText,
    pub name: SurrogateText,
}

impl PackageKey {
    /// Key the package a lockfile pins.
    pub fn of(purl: &Purl) -> PackageKey {
        PackageKey::named_by(&SurrogateText::Text(purl.ecosystem.clone()), purl.name.clone())
    }

    /// Key the package an advisory names.
    fn named_by(ecosystem: &SurrogateText, name: SurrogateText) -> PackageKey {
        PackageKey { ecosystem: canonical_ecosystem(ecosystem), name }
    }

    fn digest(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }
}

/// An advisory bounded to some versions of a package: the affected entry that bounds it and the
/// advisory, without its affected packages.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundedAdvisory {
    pub affected: OsvAffected,
    pub record: Rc<OsvRecord>,
}

/// The advisories that name one package, in the order read: those that affect every version, each
/// without its affected packages, and those bounded to some.
#[derive(Debug, Default, PartialEq)]
pub struct PackageAdvisories {
    pub whole: Vec<Rc<OsvRecord>>,
    pub bounded: Vec<BoundedAdvisory>,
}

impl PackageAdvisories {
    /// Add a record under each of its entries that names the package.
    fn add(&mut self, mut record: OsvRecord, package: &PackageKey) -> Result<(), Raised> {
        let affected = std::mem::take(&mut record.affected);
        let record = Rc::new(record);
        for entry in affected {
            if PackageKey::named_by(&entry.ecosystem, entry.name.clone()) != *package {
                continue;
            }
            if covers_all_versions(&entry)? {
                self.whole.push(Rc::clone(&record));
            } else {
                self.bounded.push(BoundedAdvisory { affected: entry, record: Rc::clone(&record) });
            }
        }
        Ok(())
    }
}

/// A line that names a package, by the package's digest, sorted by package and then in the order read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct IndexedLine {
    package: u64,
    file: usize,
    start: usize,
}

/// The advisories of the database.
#[derive(Debug, Default)]
pub struct AdvisoryCorpus {
    files: Vec<String>,
    lines: Vec<IndexedLine>,
}

impl AdvisoryCorpus {
    /// List the advisories that name a package.
    pub fn advisories_of(&self, package: &PackageKey) -> Result<PackageAdvisories, Raised> {
        let digest = package.digest();
        let first = self.lines.partition_point(|line| line.package < digest);
        let mut found = PackageAdvisories::default();
        for line in self.lines[first..].iter().take_while(|line| line.package == digest) {
            let rest = &self.files[line.file][line.start..];
            let text = rest.split(LINE_ENDS).next().unwrap_or_default();
            let narrowed = StoredLine::of(text).map(|line| line.narrowed_to(|ecosystem, name| key_of(ecosystem, name) == *package));
            if let Some(record) = record_of_line(narrowed.as_deref().unwrap_or(text))? {
                found.add(record, package)?;
            }
        }
        Ok(found)
    }

    /// Tell whether the database holds no advisory.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

/// The characters a records file's lines end at.
const LINE_ENDS: [char; 2] = ['\n', '\r'];

fn key_of(ecosystem: &str, name: &str) -> PackageKey {
    PackageKey::named_by(&SurrogateText::Text(ecosystem.to_string()), SurrogateText::Text(name.to_string()))
}

/// An index being built one records file at a time.
#[derive(Default)]
pub struct CorpusBuilder {
    corpus: AdvisoryCorpus,
}

impl CorpusBuilder {
    /// Index the lines of a records file after the files before it, without the advisories left out.
    pub fn add_file(&mut self, text: String, left_out: &[&str]) -> Result<(), Raised> {
        let (file, mut start) = (self.corpus.files.len(), 0);
        for line in text.split(LINE_ENDS) {
            let mut index = |package: &PackageKey| self.corpus.lines.push(IndexedLine { package: package.digest(), file, start });
            match StoredLine::of(line).filter(|stored| !left_out.iter().any(|id| stored.names_advisory(id))) {
                Some(stored) => stored.packages().for_each(|(ecosystem, name)| index(&key_of(ecosystem, name))),
                None => packages_read_from(line, left_out)?.iter().for_each(index),
            }
            start += line.len() + 1;
        }
        self.corpus.files.push(text);
        Ok(())
    }

    /// Finish the index.
    pub fn finish(mut self) -> AdvisoryCorpus {
        self.corpus.lines.sort_unstable();
        self.corpus.lines.dedup();
        self.corpus.lines.shrink_to_fit();
        self.corpus
    }
}

/// Read a line of any layout and list the packages its record names, none for a line that holds no
/// record or one left out.
fn packages_read_from(line: &str, left_out: &[&str]) -> Result<Vec<PackageKey>, Raised> {
    let Some(record) = record_of_line(line)? else { return Ok(Vec::new()) };
    if record.is_named_in(left_out)? {
        return Ok(Vec::new());
    }
    record.affected.into_iter().map(|entry| covers_all_versions(&entry).map(|_| PackageKey::named_by(&entry.ecosystem, entry.name))).collect()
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
    for pair in range.event_pairs() {
        pair?;
    }
    Ok(matches!(range.events.as_slice(), [only] if is_text(&only[0], "introduced") && is_text(&only[1], "0")))
}
