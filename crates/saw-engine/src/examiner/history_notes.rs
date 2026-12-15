//! Keeps the notes the git-history matcher leaves beside its findings.

use std::cell::RefCell;

use saw_detect::matchers::git_history::HistoryNote;

use crate::examiner::folder::Gaps;

/// The notes the history matcher leaves beside its findings, shared by every reading of a target.
#[derive(Debug, Default)]
pub(crate) struct HistoryNotes {
    pub(crate) merges_left_unchecked: RefCell<Vec<String>>,
    pub(crate) replay_warnings: RefCell<Vec<String>>,
}

impl HistoryNotes {
    /// Keep one note. Takes the note and where a note on what was covered is recorded.
    pub(crate) fn keep(&self, note: HistoryNote, gaps: &Gaps) {
        match note {
            HistoryNote::MergesLeftUnchecked(note) => self.merges_left_unchecked.borrow_mut().push(note),
            HistoryNote::NotKnownClean(note) => gaps.record_coverage_note(note),
            HistoryNote::ReplayUnavailable(warning) => self.replay_warnings.borrow_mut().push(warning),
        }
    }
}
