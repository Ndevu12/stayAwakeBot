//! Who a commit saw makes names as its author and committer.

use std::ffi::OsString;

/// Each author and committer variable a commit is made with, given to git whatever the environment names.
pub type CommitIdentity = Vec<(&'static str, OsString)>;

/// Name one person as both the author and the committer.
pub fn author_and_committer(name: &str, email: &str) -> CommitIdentity {
    let variables = [("GIT_AUTHOR_NAME", name), ("GIT_COMMITTER_NAME", name), ("GIT_AUTHOR_EMAIL", email), ("GIT_COMMITTER_EMAIL", email)];
    variables.into_iter().map(|(variable, value)| (variable, value.into())).collect()
}
