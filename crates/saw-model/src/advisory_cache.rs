//! The words the engine and the renderers share about the offline advisory database: its health,
//! what stands against relying on it, and what an update wrote or why it stopped.

use saw_utils::data_value::Value;
use saw_utils::numbers::UnboundedInt;

/// One ecosystem's counts, its name written as main prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemTally {
    pub ecosystem: String,
    pub count: UnboundedInt,
    pub malicious: UnboundedInt,
    pub vulnerabilities: UnboundedInt,
}

/// A value the manifest holds, raw and printed.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestField {
    pub value: Value,
    pub shown: String,
}

/// The health of an advisory database whose manifest could be read, each field as main's health
/// report holds it under the same name.
#[derive(Debug, Clone, PartialEq)]
pub struct CacheHealth {
    pub folder: String,
    pub schema: ManifestField,
    pub schema_compatible: bool,
    pub saved_by_this_saw: bool,
    pub snapshot: ManifestField,
    pub generated_at: ManifestField,
    pub age_days: Option<i64>,
    pub integrity_ok: bool,
    pub mismatches: Vec<String>,
    pub total_malicious: UnboundedInt,
    pub total_vulnerabilities: UnboundedInt,
    pub ecosystems: Vec<EcosystemTally>,
}

/// What reading the advisory database found.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheReading {
    /// No usable manifest in the folder.
    Absent { folder: String },
    Present(Box<CacheHealth>),
}

/// The overall verdict on the advisory database: its first problem, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheVerdict {
    Absent,
    Fresh,
    OlderFormat,
    SavedByOlderSaw,
    IntegrityFailed,
    SnapshotDiffers,
    AgeUnknown,
    Stale,
}

/// One reason the advisory database cannot be relied on, in the order main reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheProblem {
    /// The database is in a format this saw no longer reads.
    OlderFormat { schema: String },
    /// An older saw saved it.
    SavedByOlderSaw,
    /// A records file no longer matches its digest.
    IntegrityFailed,
    /// The snapshot is not the one the operator pinned.
    SnapshotDiffers { snapshot: String, required: String },
    /// The operator set a most age and the database's age is unknown.
    AgeUnknown,
    /// The database is older than the operator allows.
    TooOld { age_days: i64, most_days: String },
}

/// One ecosystem an update wrote, with its counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatedEcosystem {
    pub ecosystem: String,
    pub malicious: usize,
    pub vulnerabilities: usize,
}

/// Why an update stopped: a request it cannot carry out, or a failure on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStopped {
    /// The request named something saw cannot update, as main's `ValueError` family does.
    Refused { exception: String, text: String },
    /// The download, the reading or the writing failed.
    Failed { exception: String, text: String },
}
