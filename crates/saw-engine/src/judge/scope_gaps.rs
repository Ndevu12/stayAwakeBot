//! The gaps a scan of one local target owes beyond what it read: a target where nothing could be
//! read, and one whose checks that key on where a file sits could not be evaluated.

use saw_model::judgement::{Gap, GapKind};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Judgement;

/// What a target where nothing could be read carries in place of a verdict.
pub const NOTHING_TO_READ: &str = "nothing here could be read, so this target carries no verdict — a gap, not a clean result. \
                                   The coverage notes say what was skipped and why";

impl Judgement {
    /// Record that nothing in the subject could be read, in place of every other gap.
    pub fn nothing_was_read(&mut self) {
        self.coverage.gaps = vec![Gap { kind: GapKind::NotRead, detail: NOTHING_TO_READ.to_string() }];
    }

    /// Record why the subject cannot be called clean, unless a gap is recorded already. Takes why.
    pub fn unsure(&mut self, why: String) {
        if self.coverage.is_complete() {
            self.coverage.gaps.push(Gap { kind: GapKind::Unchecked, detail: why });
        }
    }

    /// Drop the notes that start with some text. Takes the text.
    pub fn drop_notes_starting_with(&mut self, start: &str) {
        self.notes.retain(|note| !note.view().starts_with(start));
    }

    /// Add notes to the judgement. Takes them.
    pub fn add_notes(&mut self, notes: impl IntoIterator<Item = String>) {
        self.notes.extend(notes.into_iter().map(SurrogateText::from));
    }
}
