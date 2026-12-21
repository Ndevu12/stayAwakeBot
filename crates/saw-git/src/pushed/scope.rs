//! Establishes what a push sends: what its new work adds, what each pushed ref will serve that it
//! did not serve before, and the older commits whose versions are listed a chunk at a time.

use std::path::Path;

use super::listing::{collect, commits_between, diff_entries, held, introduced_by, peeled, whole_tree, Listed};
use super::remote::believed;
use super::{Collected, CommitWithParents, PushScope, PushUpdate, Role, is_absent};
use crate::calls::DIFF_TREE_BETWEEN;
use crate::own_view::OwnView;
use crate::{Git, Pass};

/// Establish what a push sends up to a bound, leaving the history the remote is not shown to hold
/// to `history_entries`. Gives None when git could not answer.
pub fn introduced(git: &Git, pass: Option<&Pass>, repo: &Path, updates: &[PushUpdate], remote: Option<&str>, limit: usize) -> Option<PushScope> {
    let view = OwnView::new(git, pass, repo);
    let live: Vec<&PushUpdate> = updates.iter().filter(|update| update.publishes()).collect();
    let mut scope = PushScope::default();
    if live.is_empty() {
        return Some(scope);
    }
    let kinds = peeled(&view, &live.iter().map(|update| update.local_oid.clone()).collect::<Vec<_>>());
    let held = held(&view, &live.iter().filter(|update| !is_absent(&update.remote_oid)).map(|update| update.remote_oid.clone()).collect::<Vec<_>>());
    let (kinds, held) = (kinds?, held?);
    for update in &live {
        let (oid, kind) = &kinds[&update.local_oid];
        if kind == "commit" && !scope.tips.iter().any(|(tip, _)| tip == oid) {
            scope.tips.push((oid.clone(), update.local_ref.clone()));
        } else if kind == "blob" {
            scope.unnamed.push(oid.clone());
        }
    }
    let mut found: Vec<(Listed, Role)> = Vec::new();
    if !scope.tips.is_empty() {
        let tips: Vec<String> = scope.tips.iter().map(|(tip, _)| tip.clone()).collect();
        let excluded: Vec<String> = held.iter().cloned().collect();
        let commits = commits_between(&view, &tips, &excluded, None)?;
        let newer = believed(&view, remote, &live).and_then(|remote| commits_between(&view, &tips, &excluded, Some(&remote)));
        let work: Vec<CommitWithParents> = match newer {
            None => {
                scope.history_merges = merges_among(&commits);
                scope.history = commits;
                scope.history_role = Role::NewWork;
                Vec::new()
            }
            Some(newer) => {
                let fresh: std::collections::BTreeSet<&String> = newer.iter().map(|(commit, _)| commit).collect();
                let (work, history): (Vec<CommitWithParents>, Vec<CommitWithParents>) = commits.into_iter().partition(|(commit, _)| fresh.contains(commit));
                scope.history = history;
                work
            }
        };
        scope.merges = merges_among(&work);
        let raw = introduced_by(&view, &work)?;
        found.extend(diff_entries(&raw).into_iter().map(|entry| (entry, Role::NewWork)));
    }
    let mut served: Vec<(Listed, Role)> = Vec::new();
    for update in &live {
        let (tip, kind) = &kinds[&update.local_oid];
        if kind == "blob" {
            continue;
        }
        let listed = if !is_absent(&update.remote_oid) && held.contains(&update.remote_oid) {
            view.fed(DIFF_TREE_BETWEEN.with(&[&update.remote_oid, tip]), Vec::new()).map(|raw| diff_entries(&raw))
        } else {
            whole_tree(&view, tip)
        }?;
        let commit = if kind == "commit" { tip.clone() } else { String::new() };
        served.extend(listed.into_iter().map(|entry| (Listed { commit: commit.clone(), ..entry }, Role::Served)));
    }
    found.extend(served);
    let Collected { entries, submodules, complete } = collect(found, limit);
    (scope.entries, scope.submodules, scope.complete) = (entries, submodules, complete);
    Some(scope)
}

/// List what some commits a push carries add, each version given a role, up to a bound. Gives None
/// when git could not answer.
pub fn history_entries(git: &Git, pass: Option<&Pass>, repo: &Path, commits: &[CommitWithParents], role: Role, limit: usize) -> Option<Collected> {
    if commits.is_empty() {
        return Some(Collected { complete: true, ..Collected::default() });
    }
    let raw = introduced_by(&OwnView::new(git, pass, repo), commits)?;
    Some(collect(diff_entries(&raw).into_iter().map(|entry| (entry, role)), limit))
}

fn merges_among(commits: &[CommitWithParents]) -> Vec<String> {
    commits.iter().filter(|(_, parents)| parents.len() > 1).map(|(commit, _)| commit.clone()).collect()
}
