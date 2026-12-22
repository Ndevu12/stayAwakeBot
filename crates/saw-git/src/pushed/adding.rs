//! Which commits add one of some file versions against their first parent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::CommitWithParents;
use super::listing::{INTRODUCING, diff_entries, introduced_by};
use crate::Git;
use crate::own_view::OwnView;

/// One file version: its path and blob id.
type Version = (SurrogateText, String);

/// Map each wanted file version to the commits that add it, None when git could not answer.
pub fn adding_commits(git: &Git, repo: &Path, commits: &[CommitWithParents], wanted: &BTreeSet<Version>) -> Option<BTreeMap<Version, BTreeSet<String>>> {
    if commits.is_empty() || wanted.is_empty() {
        return Some(BTreeMap::new());
    }
    let raw = introduced_by(&OwnView::new(git, None, repo), commits)?;
    let mut out: BTreeMap<Version, BTreeSet<String>> = BTreeMap::new();
    for entry in diff_entries(&raw) {
        let version = (entry.path, entry.oid);
        if INTRODUCING.contains(&entry.status) && wanted.contains(&version) {
            out.entry(version).or_default().insert(entry.commit);
        }
    }
    Some(out)
}
