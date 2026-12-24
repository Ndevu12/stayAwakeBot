//! Reads what a delivery's history holds: the commits that changed a path, ancestry, and what a commit stores.

use std::collections::BTreeSet;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use crate::calls::{
    DIFF_NAMES_OF_KINDS_NO_RENAMES, LOG_PATH_COMMITS, LOG_PATH_COMMITS_FROM,
    LOG_PATH_COMMITS_ON_EVERY_BRANCH, LS_TREE_FILES_AT, MERGE_BASE_IS_ANCESTOR, REV_PARSE_QUIETLY,
    SHOW_REF_EXISTS,
};
use crate::history::GitRepo;

pub use crate::history::commits::parents;
pub use crate::history::objects::read_blobs;
pub use crate::history::reads::{Entry, GITLINK_MODE, TREE_MODE};
pub use crate::history::trees::{entries_at, entry_at};

/// Where a walk of a path's history starts.
#[derive(Debug, Clone, Copy)]
pub enum Walk<'w> {
    FromHead,
    From(&'w str),
    EveryBranch,
}

/// List the commits that changed a path, newest first and at most 100000, None when git could not walk it.
pub fn path_commits(
    repo: &GitRepo<'_>,
    path: &SurrogateText,
    walk: Walk<'_>,
) -> Option<Vec<String>> {
    let call = match walk {
        Walk::FromHead => LOG_PATH_COMMITS.call(),
        Walk::From(start) if is_full_id(start) => LOG_PATH_COMMITS_FROM.with(&[start]),
        Walk::From(_) => return None,
        Walk::EveryBranch => LOG_PATH_COMMITS_ON_EVERY_BRANCH.call(),
    };
    let listed = repo.listing(call, vec![encoded(path)?])?;
    Some(
        decoded_text(&listed)
            .lines()
            .map(|line| line.trim_matches(is_space))
            .filter(|line| !line.is_empty())
            .map(String::from)
            .collect(),
    )
}

/// Tell whether a text is a whole lowercase commit id.
fn is_full_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Ask whether one commit is an ancestor of another, None when git could not tell.
pub fn is_ancestor(repo: &GitRepo<'_>, ancestor: &str, descendant: &str) -> Option<bool> {
    let done = repo.finished(
        MERGE_BASE_IS_ANCESTOR.with(&[ancestor, descendant]),
        Vec::new(),
        None,
    )?;
    match done.code {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// Name the commit a revision resolves to, empty when it names none.
pub fn commit_named(repo: &GitRepo<'_>, revision: &str) -> String {
    repo.trimmed(REV_PARSE_QUIETLY.with(&[&format!("{revision}^{{commit}}")]))
}

/// Name the tree a commit stores, empty when the repository does not hold it.
pub fn tree_named(repo: &GitRepo<'_>, commit: &str) -> String {
    repo.trimmed(REV_PARSE_QUIETLY.with(&[&format!("{commit}^{{tree}}")]))
}

/// Name the commit a whole ref name or a whole commit id stands for, None when the repository holds none.
/// No other ref is taken in its place.
pub fn commit_at(repo: &GitRepo<'_>, name: &str) -> Option<String> {
    let is_a_ref = || {
        name.starts_with("refs/")
            && repo
                .finished(SHOW_REF_EXISTS.with(&[name]), Vec::new(), None)
                .is_some_and(|done| done.succeeded())
    };
    if !is_full_id(name) && !is_a_ref() {
        return None;
    }
    Some(commit_named(repo, name)).filter(|commit| is_full_id(commit))
}

/// List the paths of the filter's kinds that differ between two commits, a rename as its two ends, None when git could not compare them.
pub fn changed_without_renames(
    repo: &GitRepo<'_>,
    base: &str,
    target: &str,
    diff_filter: &str,
) -> Option<BTreeSet<SurrogateText>> {
    let listed = repo.listing(
        DIFF_NAMES_OF_KINDS_NO_RENAMES.with(&[diff_filter, base, target]),
        Vec::new(),
    )?;
    Some(
        listed
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(decoded)
            .collect(),
    )
}

/// List the files HEAD holds under a folder, None when git could not read HEAD.
pub fn files_under(repo: &GitRepo<'_>, folder: &SurrogateText) -> Option<Vec<SurrogateText>> {
    let listed = repo.listing(LS_TREE_FILES_AT.with(&["HEAD"]), vec![encoded(folder)?])?;
    let records = listed
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty());
    records
        .map(|record| {
            record
                .iter()
                .position(|byte| *byte == b'\t')
                .map(|tab| decoded(&record[tab + 1..]))
        })
        .collect()
}
