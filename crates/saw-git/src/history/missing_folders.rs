//! Asks about commits with every folder a path goes over there, and with only the folders each commit holds.

use std::cell::Cell;

use super::GitRepo;

/// Whether a path goes on over a folder its commit does not hold, and whether one came to such a folder.
pub(super) struct MissingFolders {
    are_gone_over: bool,
    were_met: Cell<bool>,
}

impl MissingFolders {
    pub(super) fn gone_over() -> MissingFolders {
        MissingFolders { are_gone_over: true, were_met: Cell::new(false) }
    }

    /// Tell whether a path that came to such a folder goes on.
    pub(super) fn let_pass(&self) -> bool {
        self.were_met.set(true);
        self.are_gone_over
    }
}

impl GitRepo<'_> {
    /// Ask a question with every folder there, and again with only those of the commits when a path went over another one. Gives each
    /// answer, None when one is missing.
    pub fn with_and_without_missing_folders<T>(&self, question: impl Fn(&GitRepo<'_>) -> Option<T>) -> Option<Vec<T>> {
        let every_folder = GitRepo::new(&self.repo, self.git, self.pass);
        let mut answers = vec![question(&every_folder)?];
        if every_folder.missing_folders.were_met.get() {
            let missing_folders = MissingFolders { are_gone_over: false, were_met: Cell::new(false) };
            answers.push(question(&GitRepo { missing_folders, ..every_folder })?);
        }
        Some(answers)
    }
}
