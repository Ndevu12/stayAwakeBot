//! The gaps a scan of one local target owes beyond what it read: a target where nothing could be
//! read, one whose checks that key on where a file sits could not be evaluated, and what was found
//! unread after the judge read the examination.

use saw_model::judgement::{Gap, GapKind};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Judgement;
use super::notes::unreadable;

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

    /// Record more of the subject unread, each line once, in the sentence the judge gives what could
    /// not be read. Takes the lines. A judgement with read errors has its unreadable gap rewritten in
    /// place. One without gains that gap first, where the judge puts it.
    pub fn add_unread(&mut self, lines: impl IntoIterator<Item = String>) {
        let before = (!self.read_errors.is_empty()).then(|| unreadable(&self.read_errors));
        let known = self.read_errors.len();
        for line in lines {
            if !self.read_errors.contains(&line) {
                self.read_errors.push(line);
            }
        }
        if self.read_errors.len() == known {
            return;
        }
        let gap = Gap { kind: GapKind::Unreadable, detail: unreadable(&self.read_errors) };
        let judged = before.and_then(|detail| self.coverage.gaps.iter().position(|found| found.kind == GapKind::Unreadable && found.detail == detail));
        match judged {
            Some(at) => self.coverage.gaps[at] = gap,
            None => self.coverage.gaps.insert(0, gap),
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
