//! The words the engine and the renderers share about an update of the offline advisory database:
//! what it wrote, where it stopped and why, and its verdict.

/// One ecosystem an update wrote, with its counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatedEcosystem {
    pub ecosystem: String,
    pub count: usize,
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

/// Where an update stopped: the ecosystem it was making ready, none while putting files in place, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateStop {
    pub ecosystem: Option<String>,
    pub stopped: UpdateStopped,
}

/// The manifest an update wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedManifest {
    pub snapshot: String,
    pub generated_at: String,
}

/// What an update did: each ecosystem written, in the order asked, then where it stopped or the
/// manifest it wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub written: Vec<UpdatedEcosystem>,
    pub stop: Option<UpdateStop>,
    pub saved: Option<SavedManifest>,
}

/// The overall verdict on an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateVerdict {
    /// Every ecosystem and the manifest were written.
    Updated,
    /// Some ecosystems were put in place before the update stopped.
    PartlyUpdated,
    /// The update stopped and the database is unchanged.
    Failed,
}
