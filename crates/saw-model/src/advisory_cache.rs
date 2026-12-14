//! The words the engine and the renderers share about the offline advisory database: its health,
//! what stands against relying on it, and what an update wrote or why it stopped.

/// One ecosystem's counts, each written as main prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemTally {
    pub ecosystem: String,
    pub malicious: String,
    pub vulnerabilities: String,
}

/// The health of an advisory database whose manifest could be read, each value written as main
/// prints it. `snapshot` and `generated_at` are none when the manifest leaves them empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheHealth {
    pub folder: String,
    pub schema: String,
    pub schema_compatible: bool,
    pub saved_by_this_saw: bool,
    pub snapshot: Option<String>,
    pub generated_at: Option<String>,
    pub age_days: Option<i64>,
    pub integrity_ok: bool,
    pub mismatches: Vec<String>,
    pub total_malicious: String,
    pub total_vulnerabilities: String,
    pub ecosystems: Vec<EcosystemTally>,
}

/// What reading the advisory database found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheReading {
    /// No usable manifest in the folder.
    Absent { folder: String },
    Present(Box<CacheHealth>),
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
