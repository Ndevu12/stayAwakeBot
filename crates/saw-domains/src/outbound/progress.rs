//! What a push check has established while it reads.

use std::collections::HashSet;

use saw_git::pushed::{Introduced, PushScope, Role};
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// One stored version of one path.
pub(super) type Key = (SurrogateText, String);

/// A commit whose files are still to list, its parents and the role its versions take.
pub(super) type Unlisted = (String, Vec<String>, Role);

/// Name the version an entry holds.
pub(super) fn key_of(entry: &Introduced) -> Key {
    (entry.path.clone(), entry.oid.clone())
}

/// What a push check has established, for its report.
#[derive(Default)]
pub(super) struct Progress {
    pub stop: bool,
    pub scope: Option<PushScope>,
    pub queue: Vec<Introduced>,
    pub earlier: Vec<Introduced>,
    pub from_history: HashSet<Key>,
    pub listed: HashSet<String>,
    pub unlisted_now: Vec<Unlisted>,
    pub unlisted_earlier: Vec<Unlisted>,
    pub push_read: bool,
    pub done: HashSet<Key>,
    pub unread: HashSet<Key>,
    pub verified: Vec<Key>,
    pub confirmed: Vec<(Finding, String, Role)>,
    pub suspicious: Vec<SurrogateText>,
    pub read_in_part: usize,
    pub outside_git: usize,
}
