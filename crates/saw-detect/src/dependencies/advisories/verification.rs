//! Says whether the records files an advisory index was built from were all read and matched the
//! digests their manifest gives, so a caller can tell a verified database from one trusted in part.

use saw_utils::encodings::surrogate_text::SurrogateText;

/// Why one records file the manifest lists did not count as verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyUnverified {
    /// Its content differs from the digest its manifest entry gives, so it was skipped with a warning.
    DiffersFromItsDigest,
    /// It could not be opened or read as a regular file, so it was skipped; with a digest in its
    /// manifest entry this also gave a warning.
    CouldNotBeRead,
    /// Its manifest entry gives no digest, so its records were loaded without a check.
    LoadedWithoutADigest,
}

/// A records file the manifest lists that did not count as verified: its ecosystem and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedRecordsFile {
    pub ecosystem: SurrogateText,
    pub why: WhyUnverified,
}

/// Whether every records file the manifest lists was loaded and verified against its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordsVerification {
    /// No index was built: the manifest is missing, unusable or of another layout, or the reading
    /// raised.
    NoIndexBuilt,
    /// Every records file the manifest lists was read and matched the digest its entry gives; a
    /// manifest that lists none counts here.
    EveryFileVerified,
    /// At least one listed records file was skipped, differs from its digest or has none, each in
    /// the manifest's order.
    NotEveryFileVerified(Vec<UnverifiedRecordsFile>),
}

impl RecordsVerification {
    /// Tell whether the index was built from records files that were every one verified. Returns
    /// the answer.
    pub fn is_every_file_verified(&self) -> bool {
        matches!(self, RecordsVerification::EveryFileVerified)
    }

    /// Return the verification of an index built with the given unverified files. Takes them, in
    /// the manifest's order. Returns the verification.
    pub fn of_built_index(unverified: Vec<UnverifiedRecordsFile>) -> RecordsVerification {
        if unverified.is_empty() { RecordsVerification::EveryFileVerified } else { RecordsVerification::NotEveryFileVerified(unverified) }
    }
}
