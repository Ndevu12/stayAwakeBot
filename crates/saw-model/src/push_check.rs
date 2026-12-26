//! What a check of a push established, as its report states it.

use crate::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// A confirmed finding and the commit it was found at, empty for none.
pub type FoundAt = (Finding, String);

/// What a push check found and how far it got, for its report.
#[derive(Debug, Clone)]
pub struct PushCheckFacts {
    /// The remote git named for the push, empty for none.
    pub remote: String,
    /// The repository as its report shows it.
    pub display: String,
    /// Confirmed findings in what this push adds or a pushed ref serves.
    pub in_this_push: Vec<FoundAt>,
    /// Confirmed findings in new work an earlier push left to read.
    pub in_earlier_work: Vec<FoundAt>,
    /// Confirmed findings in older history this push carries.
    pub in_history: Vec<FoundAt>,
    /// Confirmed findings in history an earlier push left to read.
    pub in_earlier_history: Vec<FoundAt>,
    /// Whether a finding is in work made on this machine.
    pub made_here: bool,
    /// The files this push adds that look suspicious, each once.
    pub suspicious: Vec<SurrogateText>,
    /// How far the check got.
    pub verdict: PushVerdict,
    /// Whether the check of an earlier push is still to finish.
    pub earlier_still_running: bool,
    /// Whether part of the check of an earlier push could not be kept for later.
    pub earlier_not_kept: bool,
}

/// How far a push check got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushVerdict {
    /// Part of the push was not read.
    NotFullyChecked { own_changes_clean: bool, later: FinishLater },
    /// Everything was read and a worm was confirmed.
    Confirmed,
    /// Everything was read and no worm was confirmed.
    Read { checked: usize, read_in_part: usize, outside_git: usize, submodules: usize, links_not_held: usize, merges: bool },
}

/// What happens to the part of a push check left unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishLater {
    /// The next push from the repository finishes it.
    NextPush,
    /// Part of it could not be kept.
    NotKept,
    /// Nothing is said.
    Unsaid,
}

impl PushCheckFacts {
    /// Tell whether any worm was confirmed.
    pub fn confirmed(&self) -> bool {
        [&self.in_this_push, &self.in_earlier_work, &self.in_history, &self.in_earlier_history].iter().any(|found| !found.is_empty())
    }

    /// Give the check's status: 1 for a confirmed worm, 2 for a push not fully checked, else 0.
    pub fn status(&self) -> u8 {
        match self.verdict {
            PushVerdict::NotFullyChecked { .. } if !self.confirmed() => 2,
            PushVerdict::NotFullyChecked { .. } | PushVerdict::Confirmed => 1,
            PushVerdict::Read { .. } => 0,
        }
    }
}
