//! The history questions choosing a remediation asks of a repository, answered by git.

use saw_git::history::GitRepo;
use saw_git::history::file_versions::CommitSummary;
use saw_git::merge::{file_text_at, stores_path};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The most first-parent commits read back when looking for a clean version.
pub const COMMITS_READ: usize = 50;

/// What choosing a remediation asks of a file's history.
pub trait FileHistory {
    /// Tell whether the folder is a repository's working tree.
    fn is_repository(&self) -> bool;
    /// Tell whether the index tracks a path.
    fn tracks(&self, path: &SurrogateText) -> bool;
    /// List the first-parent commits that changed a path, newest first, None when git could not.
    fn first_parent_commits(&self, path: &SurrogateText) -> Option<Vec<String>>;
    /// Tell whether a commit stores content at a path, None when git could not tell.
    fn stores_path(&self, commit: &str, path: &SurrogateText) -> Option<bool>;
    /// Read the blob id and text a commit holds at a path, None when git could not.
    fn file_text_at(&self, commit: &str, path: &SurrogateText) -> Option<(String, String)>;
    /// Read a commit's author, email, date and subject.
    fn commit_summary(&self, commit: &str) -> CommitSummary;
}

/// A repository's history, read through git.
pub struct RepositoryHistory<'a> {
    pub repo: &'a GitRepo<'a>,
}

impl FileHistory for RepositoryHistory<'_> {
    fn is_repository(&self) -> bool {
        self.repo.is_work_tree()
    }

    fn tracks(&self, path: &SurrogateText) -> bool {
        self.repo.tracks(path)
    }

    fn first_parent_commits(&self, path: &SurrogateText) -> Option<Vec<String>> {
        self.repo.first_parent_commits_of(path, COMMITS_READ)
    }

    fn stores_path(&self, commit: &str, path: &SurrogateText) -> Option<bool> {
        stores_path(self.repo, commit, path).ok()
    }

    fn file_text_at(&self, commit: &str, path: &SurrogateText) -> Option<(String, String)> {
        file_text_at(self.repo, commit, path)
    }

    fn commit_summary(&self, commit: &str) -> CommitSummary {
        self.repo.commit_summary(commit)
    }
}
