//! Asks about commits with every folder a path goes over there, and with only the folders each commit holds.

use std::cell::Cell;
use std::rc::Rc;

use super::GitRepo;
use super::read_before::ReadBefore;

/// Which folders a path goes over without its commit holding them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GoneOver {
    /// Each one the commit holds nothing for in any letter case.
    Missing,
    /// Each one the commit holds nothing for in the same letters.
    MissingInTheseLetters,
    None,
}

/// The folders that paths go over without their commit holding them, whether a disk shows the spellings of a folder as one folder,
/// and whether a path came to one or the other.
pub(super) struct MissingFolders {
    gone_over: GoneOver,
    joins_spellings: bool,
    met: Cell<bool>,
    met_in_other_letters: Cell<bool>,
    met_another_spelling: Cell<bool>,
}

impl MissingFolders {
    pub(super) fn gone_over() -> MissingFolders {
        MissingFolders::going_over(GoneOver::Missing, false)
    }

    fn going_over(gone_over: GoneOver, joins_spellings: bool) -> MissingFolders {
        MissingFolders { gone_over, joins_spellings, met: Cell::new(false), met_in_other_letters: Cell::new(false), met_another_spelling: Cell::new(false) }
    }

    /// Tell whether a path goes on over a folder its commit holds nothing for.
    pub(super) fn let_pass(&self) -> bool {
        self.met.set(true);
        self.gone_over != GoneOver::None
    }

    /// Tell whether a disk is taken to show the spellings of a folder as one folder. Never where other letters count as nothing.
    pub(super) fn joins_spellings(&self) -> bool {
        self.joins_spellings && self.gone_over != GoneOver::MissingInTheseLetters
    }

    /// Note that a path went on in another spelling of a folder.
    pub(super) fn went_into_another_spelling(&self) {
        self.met_another_spelling.set(true);
    }

    /// Tell whether what a commit holds in other letters counts as nothing.
    pub(super) fn count_other_letters_as_missing(&self) -> bool {
        self.met_in_other_letters.set(true);
        self.gone_over == GoneOver::MissingInTheseLetters
    }
}

impl GitRepo<'_> {
    /// Ask a question with every folder there, and again with only those of the commits when a path went over another one, on a disk
    /// of either letter case. Gives each answer, those with the spellings of a folder as one folder first, None when one is missing.
    pub fn with_and_without_missing_folders<T>(&self, question: impl Fn(&GitRepo<'_>) -> Option<T>) -> Option<Vec<T>> {
        let read_before = Rc::default();
        let (mut answers, met_another_spelling) = self.in_each_view(true, &question, &read_before)?;
        if met_another_spelling {
            answers.extend(self.in_each_view(false, &question, &read_before)?.0);
        }
        Some(answers)
    }

    /// Ask a question in each view of the folders a path goes over, and tell whether a path went into another spelling of a folder.
    fn in_each_view<T>(&self, joins_spellings: bool, question: &impl Fn(&GitRepo<'_>) -> Option<T>, read_before: &Rc<ReadBefore>) -> Option<(Vec<T>, bool)> {
        let going_over = |gone_over| GitRepo {
            missing_folders: MissingFolders::going_over(gone_over, joins_spellings),
            read_before: Rc::clone(read_before),
            ..GitRepo::new(&self.repo, self.git, self.pass)
        };
        let first = going_over(GoneOver::Missing);
        let mut answers = vec![question(&first)?];
        let mut met_another_spelling = first.missing_folders.met_another_spelling.get();
        let others = [(first.missing_folders.met_in_other_letters.get(), GoneOver::MissingInTheseLetters), (first.missing_folders.met.get(), GoneOver::None)];
        for (_, gone_over) in others.into_iter().filter(|(met, _)| *met) {
            let view = going_over(gone_over);
            answers.push(question(&view)?);
            met_another_spelling |= view.missing_folders.met_another_spelling.get();
        }
        Some((answers, met_another_spelling))
    }

    /// Tell whether this view shows the spellings of a folder as one folder.
    pub(crate) fn joins_spellings(&self) -> bool {
        self.missing_folders.joins_spellings()
    }
}
