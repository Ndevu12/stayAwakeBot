//! Keeps each conflict resolution judged in one object store, so a later round of the same scan does not read it again.

use std::collections::BTreeMap;
use std::sync::Mutex;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::history::reads::ConflictVersions;

/// What one judgement rests on, each part named by the objects it reads: the merge, the tree its resolution is read against, the path and its conflict's versions, None when no merge was replayed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct JudgedAt {
    pub merge: String,
    pub against: String,
    pub path: SurrogateText,
    pub versions: Option<ConflictVersions>,
}

/// The conflict resolutions judged in one object store, each kept only once it was read in full.
#[derive(Debug, Default)]
pub struct JudgedResolutions {
    judged: Mutex<BTreeMap<JudgedAt, Option<String>>>,
}

impl JudgedResolutions {
    /// Find the reason judged before at a place, None when it was not judged.
    pub fn known(&self, at: &JudgedAt) -> Option<Option<String>> {
        self.judged.lock().expect("the judgements are never poisoned").get(at).cloned()
    }

    /// Keep the reason a place was judged to have, None for a resolution that wrote nothing of its own.
    pub fn keep(&self, at: JudgedAt, reason: Option<String>) {
        self.judged.lock().expect("the judgements are never poisoned").insert(at, reason);
    }
}
