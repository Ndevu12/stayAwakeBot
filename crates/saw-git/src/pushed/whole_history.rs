//! What the commits of the whole history change: on every ref, stash entry and checkout, with each tree a tag names.

use std::collections::BTreeSet;
use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::listing::{INTRODUCING, LINK_MODE, Listed, commits_between, diff_entries, introduced_by, peeled, whole_tree};
use super::{CommitWithParents, Introduced, Role};
use crate::history_tips::history_tips;
use crate::own_view::OwnView;
use crate::{Git, Pass};

/// How many commits are listed at once.
const COMMITS_AT_ONCE: usize = 2_000;

/// Hand some commits at a time to a visitor with what each changes against its first parent, and each tree a tag names with all it holds.
/// None when git could not answer or the visitor gave None.
pub(super) fn visit_changes(view: &OwnView, visit: &mut dyn FnMut(&[CommitWithParents], &[Listed]) -> Option<()>) -> Option<()> {
    let tips: Vec<String> = history_tips(view).0.into_iter().map(|(_, tip)| tip).collect();
    let (mut commits, mut trees) = (BTreeSet::new(), BTreeSet::new());
    for (id, kind) in peeled(view, &tips)?.into_values() {
        match kind.as_str() {
            "commit" => _ = commits.insert(id),
            "tree" => _ = trees.insert(id),
            _ => {}
        }
    }
    for tree in trees {
        let held: Vec<Listed> = whole_tree(view, &tree, None)?.into_iter().map(|entry| Listed { commit: tree.clone(), ..entry }).collect();
        visit(&[(tree, Vec::new())], &held)?;
    }
    if !commits.is_empty() {
        for commits in commits_between(view, &commits.into_iter().collect::<Vec<_>>(), &[], None)?.chunks(COMMITS_AT_ONCE) {
            visit(commits, &diff_entries(&introduced_by(view, commits)?))?;
        }
    }
    Some(())
}

/// List each version the whole history adds at some paths, with every commit or tagged tree that adds it. None when git could not answer.
pub fn versions_added(git: &Git, pass: Option<&Pass>, repo: &Path, paths: &BTreeSet<&SurrogateText>) -> Option<Vec<Introduced>> {
    let mut added = Vec::new();
    visit_changes(&OwnView::new(git, pass, repo), &mut |_, changes| {
        let is_wanted = |change: &&Listed| INTRODUCING.contains(&change.status) && change.mode != LINK_MODE && paths.contains(&change.path);
        added.extend(changes.iter().filter(is_wanted).map(|change| Introduced { path: change.path.clone(), oid: change.oid.clone(), link: false, executable: false, commit: change.commit.clone(), role: Role::History }));
        Some(())
    })?;
    Some(added)
}
