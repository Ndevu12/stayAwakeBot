//! The words a judgement is given in: its outcome, the coverage of the subject and where it came
//! from.

/// The outcome of a judgement, lowest precedence first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    Clean,
    Residue,
    Suspicious,
    NotVerified,
    Infected,
}

/// Why part of a subject was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GapKind {
    /// The subject could not be read at all.
    NotRead,
    /// A file or object could not be read.
    Unreadable,
    /// A part was left out by the reading rules.
    Pruned,
    /// The budget ran out first.
    OutOfTime,
    /// The engine read less than the whole subject.
    Narrowed,
    /// A part was read and could not be checked.
    Unchecked,
}

/// One part of a subject that was not read, and what it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub kind: GapKind,
    pub detail: String,
}

/// How much of a subject was read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    pub gaps: Vec<Gap>,
    /// What the request narrowed the reading to, each part of the subject it named.
    pub narrowed_to: Vec<String>,
}

impl Coverage {
    /// Return whether every part of the subject was read.
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// Return whether the whole subject was read: nothing unread, and nothing narrowed.
    pub fn reads_the_whole_subject(&self) -> bool {
        self.is_complete() && self.narrowed_to.is_empty()
    }
}

/// Where a judged subject came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Local,
    Remote,
}
