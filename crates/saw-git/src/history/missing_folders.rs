//! Asks about commits with every folder a path goes over there, and with only the folders each commit holds.

use std::cell::Cell;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::GitRepo;
use super::links_followed::LedTo;
use crate::working_tree::listed_entries::ignores_letter_case;

/// Which folders a path goes over without its commit holding them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GoneOver {
    /// Each one the commit holds nothing for in any letter case.
    Missing,
    /// Each one the commit holds nothing for in the same letters.
    MissingInTheseLetters,
    None,
}

/// The folders that paths go over without their commit holding them, and whether a path came to one.
pub(super) struct MissingFolders {
    gone_over: GoneOver,
    met: Cell<bool>,
    met_in_other_letters: Cell<bool>,
}

impl MissingFolders {
    pub(super) fn gone_over() -> MissingFolders {
        MissingFolders::going_over(GoneOver::Missing)
    }

    fn going_over(gone_over: GoneOver) -> MissingFolders {
        MissingFolders { gone_over, met: Cell::new(false), met_in_other_letters: Cell::new(false) }
    }

    /// Tell whether a path goes on over a folder its commit holds nothing for.
    pub(super) fn let_pass(&self) -> bool {
        self.met.set(true);
        self.gone_over != GoneOver::None
    }

    /// Tell whether what a commit holds in other letters counts as nothing.
    pub(super) fn count_other_letters_as_missing(&self) -> bool {
        self.met_in_other_letters.set(true);
        self.gone_over == GoneOver::MissingInTheseLetters
    }
}

impl GitRepo<'_> {
    /// Follow each path in the commit beside it to the one place a checkout leads it to once every folder on the way is there.
    /// None when git could not answer for every one.
    pub fn led_to_in_a_checkout(&self, asked: &[(String, SurrogateText)]) -> Option<Vec<LedTo>> {
        let gone_over = if ignores_letter_case(self.git, &self.repo) { GoneOver::Missing } else { GoneOver::MissingInTheseLetters };
        self.going_over(gone_over).led_to(asked)
    }

    /// Give the same repository with these folders gone over.
    fn going_over(&self, gone_over: GoneOver) -> GitRepo<'_> {
        GitRepo { missing_folders: MissingFolders::going_over(gone_over), ..GitRepo::new(&self.repo, self.git, self.pass) }
    }

    /// Ask a question with every folder there, and again with only those of the commits when a path went over another one, on a disk
    /// of either letter case. Gives each answer, None when one is missing.
    pub fn with_and_without_missing_folders<T>(&self, question: impl Fn(&GitRepo<'_>) -> Option<T>) -> Option<Vec<T>> {
        let first = self.going_over(GoneOver::Missing);
        let mut answers = vec![question(&first)?];
        if first.missing_folders.met_in_other_letters.get() {
            answers.push(question(&self.going_over(GoneOver::MissingInTheseLetters))?);
        }
        if first.missing_folders.met.get() {
            answers.push(question(&self.going_over(GoneOver::None))?);
        }
        Some(answers)
    }
}
