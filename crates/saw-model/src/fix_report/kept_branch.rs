//! A branch named like a fix branch that a discard kept.

/// Where a kept branch is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Local,
    Origin,
    Github,
}

/// What kept a branch from being deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptFor {
    /// It holds a commit saw did not make, and a checkout may have it checked out.
    OwnCommits { checked_out: bool },
    /// This repository does not have the origin's branches it is compared with.
    BranchesNotFetched,
    /// This clone holds only the latest part of its history, and may name an `origin` to fetch the rest from.
    HistoryCutShort { names_an_origin: bool },
    /// Its history could not be read.
    HistoryUnread,
}

/// A branch a discard kept, where it is and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptBranch {
    pub place: Place,
    pub name: String,
    pub kept_for: KeptFor,
}
