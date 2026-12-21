//! The history of the base a fix is built on: what the base tracks and the commits that reach it.

use saw_git::history::GitRepo;
use saw_git::history::file_versions::CommitSummary;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::{FileHistory, RepositoryHistory};
use crate::remediation::file_history::COMMITS_READ;

/// A repository's history seen from a base commit: what the base tracks and the commits reaching it.
pub struct BaseHistory<'a> {
    pub repo: &'a GitRepo<'a>,
    pub base: &'a str,
}

impl FileHistory for BaseHistory<'_> {
    fn is_repository(&self) -> bool {
        true
    }

    fn tracks(&self, path: &SurrogateText) -> bool {
        self.stores_path(self.base, path) == Some(true)
    }

    fn first_parent_commits(&self, path: &SurrogateText) -> Option<Vec<String>> {
        self.repo.first_parent_commits_from(self.base, path, COMMITS_READ)
    }

    fn stores_path(&self, commit: &str, path: &SurrogateText) -> Option<bool> {
        RepositoryHistory { repo: self.repo }.stores_path(commit, path)
    }

    fn file_text_at(&self, commit: &str, path: &SurrogateText) -> Option<(String, String)> {
        RepositoryHistory { repo: self.repo }.file_text_at(commit, path)
    }

    fn commit_summary(&self, commit: &str) -> CommitSummary {
        self.repo.commit_summary(commit)
    }
}
