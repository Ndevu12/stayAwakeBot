//! What saw says when git gave no answer.

use crate::programs::git::GitError;

const DEFECT: &str = "this is a defect in saw; please report it";

/// One sentence saw says about git, and how often it says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub sentence: String,
    /// Said once per run, else each time it happens.
    pub once_per_run: bool,
}

impl GitError {
    /// Return what saw says when git gave this answer. Returns the notice, or none when saw says
    /// nothing.
    pub fn notice(&self) -> Option<Notice> {
        match self {
            GitError::NoGit => Some(Notice { sentence: format!("saw: {self}"), once_per_run: true }),
            GitError::Refused(message) => Some(Notice { sentence: format!("saw: {message} — {DEFECT}"), once_per_run: false }),
            GitError::NotRun(_) | GitError::Failed(_) | GitError::WouldWait(_) => None,
        }
    }
}
