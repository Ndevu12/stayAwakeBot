//! Tells whether the content a merge introduced is still in the working tree, or was removed after.
//! An identical blob proves the bytes survive; a different blob proves only that the file changed.

use saw_platform::programs::git::history::reads::HistoryReads;

/// Whether the blob a merge recorded at a path is still the blob at the newest commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Present,
    Changed,
    Gone,
    Unknown,
}

impl Liveness {
    /// Write the clause a finding says for this state. Returns it.
    pub fn described(self) -> &'static str {
        match self {
            Liveness::Present => "still present in the working tree byte-for-byte",
            Liveness::Changed => "the file changed after this merge, so the lines the merge added may still be there — check it",
            Liveness::Gone => "the path no longer exists at HEAD, but the content remains in history and in any fork",
            Liveness::Unknown => "liveness could not be established",
        }
    }
}

/// Tell whether the blob a merge recorded at a path is still the blob at `HEAD`. Takes the history,
/// the merge and the path. Returns the state; an unreadable `HEAD` is never reported as gone.
pub fn introduced_liveness(history: &dyn HistoryReads, merge: &str, path: &str) -> Liveness {
    let Some(at_merge) = history.blob_id_at(merge, path) else { return Liveness::Unknown };
    match history.blob_id_at("HEAD", path) {
        None if history.tree_asked("HEAD") => Liveness::Gone,
        None => Liveness::Unknown,
        Some(at_head) if at_head == at_merge => Liveness::Present,
        Some(_) => Liveness::Changed,
    }
}
