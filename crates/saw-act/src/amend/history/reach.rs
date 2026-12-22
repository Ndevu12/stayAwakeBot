//! Which commits and branches still reach a payload, and whether two paths are one checkout.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::history::GitRepo;
use saw_git::history_tips::branches::branches_carrying;
use saw_git::own_view::OwnView;
use saw_git::pushed::CommitWithParents;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Reading;

/// Find the commits of a `(commit, parents)` graph that some tips reach.
pub fn reached_from(graph: &[CommitWithParents], tips: &[String]) -> BTreeSet<String> {
    let parents: BTreeMap<&String, &Vec<String>> = graph.iter().map(|(commit, parents)| (commit, parents)).collect();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<&String> = tips.iter().filter(|tip| parents.contains_key(tip)).collect();
    while let Some(sha) = stack.pop() {
        if seen.insert(sha.clone()) {
            stack.extend(parents.get(sha).into_iter().flat_map(|listed| listed.iter()));
        }
    }
    seen
}

/// Every branch that reaches any of the infected commits, each named once as (name, tip, local tip);
/// None when git could not tell which branches reach one of them.
pub fn branches_carrying_any(reading: &Reading<'_>, infected: &[String]) -> Option<Vec<(String, String, String)>> {
    let view = OwnView::new(reading.git, None, reading.repo);
    let mut heads: Vec<(String, String, String)> = Vec::new();
    for sha in infected {
        for head in branches_carrying(&view, sha)? {
            if !heads.iter().any(|(name, _, _)| *name == head.0) {
                heads.push(head);
            }
        }
    }
    Some(heads)
}

/// Whether any commit a ref reaches holds a path, true when that cannot be established.
pub fn committed_anywhere(objects: &GitRepo<'_>, path: &SurrogateText) -> bool {
    objects.committed_anywhere(path)
}

/// Whether two paths name the same working tree.
pub fn same_checkout(holder: &Path, repo: &Path) -> bool {
    match (holder.canonicalize(), repo.canonicalize()) {
        (Ok(holder), Ok(repo)) => holder == repo,
        _ => holder.components().eq(repo.components()),
    }
}
