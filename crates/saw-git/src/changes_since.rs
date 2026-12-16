//! Lists what a commit brings beside an earlier one: the files it adds or changes, and the merges it
//! reaches that the earlier commit does not.

use crate::calls::{DIFF_NAMES, REV_LIST_MERGES_SINCE};
use crate::repository_queries::RepositoryQueries;

/// The files a later commit adds or changes, by git's names for them, and the merges it reaches that
/// an earlier one does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFiles {
    pub files: Vec<Vec<u8>>,
    pub merges: Vec<String>,
}

/// List what a commit brings beside an earlier one, None when git could not say.
pub fn changes_since(queries: &RepositoryQueries<'_>, since: &str, head: &str) -> Option<ChangedFiles> {
    let named = queries.output(DIFF_NAMES.with(&["ACMRT", since, head]), Vec::new(), Vec::new())?;
    let merges = queries.output(REV_LIST_MERGES_SINCE.with(&[head, since]), Vec::new(), Vec::new())?;
    let files = named.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect();
    let merges = String::from_utf8(merges).ok()?.lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect();
    Some(ChangedFiles { files, merges })
}
