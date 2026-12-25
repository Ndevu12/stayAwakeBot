//! Asks a repository about one file's versions: whether the index tracks it, the first-parent
//! commits that changed it, and who wrote a commit and when.

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::split_lines;

use crate::calls::{CAT_FILE_BLOB, LS_FILES_TRACKS, REV_PARSE_IN_WORK_TREE, SHOW_AUTHOR, STORED_FIRST_PARENT_COMMITS_OF, STORED_FIRST_PARENT_COMMITS_FROM};
use crate::history::GitRepo;

/// A commit's author, email, date and subject, each empty when git did not give all four.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitSummary {
    pub author_name: String,
    pub author_email: String,
    pub date: String,
    pub subject: String,
}

impl GitRepo<'_> {
    /// Tell whether the folder is inside a repository's working tree.
    pub fn is_work_tree(&self) -> bool {
        self.trimmed(REV_PARSE_IN_WORK_TREE.call()) == "true"
    }

    /// Tell whether the index tracks a path.
    pub fn tracks(&self, path: &SurrogateText) -> bool {
        let Some(asked) = encoded(path) else { return false };
        self.finished(LS_FILES_TRACKS.call(), vec![asked], None).is_some_and(|done| done.succeeded())
    }

    /// List up to `limit` first-parent commits from HEAD that changed a path, newest first, None when git could not walk them.
    pub fn first_parent_commits_of(&self, path: &SurrogateText, limit: usize) -> Option<Vec<String>> {
        let listed = self.answer_at(STORED_FIRST_PARENT_COMMITS_OF.with(&[&limit.to_string()]), vec![encoded(path)?])?;
        Some(split_lines(&listed).into_iter().map(|line| line.trim_matches(is_space)).filter(|line| !line.is_empty()).map(String::from).collect())
    }

    /// List the first-parent commits from a commit that changed a path, newest first, None when git could not.
    pub fn first_parent_commits_from(&self, commit: &str, path: &SurrogateText, limit: usize) -> Option<Vec<String>> {
        let listed = self.answer_at(STORED_FIRST_PARENT_COMMITS_FROM.with(&[&limit.to_string(), commit]), vec![encoded(path)?])?;
        Some(split_lines(&listed).into_iter().map(|line| line.trim_matches(is_space)).filter(|line| !line.is_empty()).map(String::from).collect())
    }

    /// Read a commit's author, email, date and subject.
    pub fn commit_summary(&self, commit: &str) -> CommitSummary {
        let shown = self.trimmed(SHOW_AUTHOR.with(&[commit]));
        let parts: Vec<&str> = shown.split('\t').collect();
        if parts.len() < 4 {
            return CommitSummary::default();
        }
        CommitSummary { author_name: parts[0].into(), author_email: parts[1].into(), date: parts[2].into(), subject: parts[3].into() }
    }

    /// Read one stored blob's bytes, None when git could not read it.
    pub fn blob_bytes(&self, oid: &str) -> Option<Vec<u8>> {
        self.bytes_fed(CAT_FILE_BLOB.with(&[oid]), Vec::new())
    }
}
