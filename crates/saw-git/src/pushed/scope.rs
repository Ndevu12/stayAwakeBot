//! Establishes what a push sends: what its new work adds, what each pushed ref will serve that it
//! did not serve before, and the older commits whose versions are listed a chunk at a time.

use std::collections::HashMap;
use std::path::Path;

use super::listing::{collect, commits_between, diff_entries, held, introduced_by, peeled, whole_tree, Listed};
use super::remote::believed;
use super::through_links::{ThroughLinks, ToolFolders, through_links};
use super::{Collected, CommitWithParents, PushScope, PushUpdate, Role, is_absent};
use crate::calls::DIFF_TREE_BETWEEN;
use crate::own_view::OwnView;
use crate::{Git, Pass};

/// Establish what a push sends up to a bound, leaving the history the remote is not shown to hold
/// to `history_entries`. Gives None when git could not answer.
pub fn introduced(git: &Git, pass: Option<&Pass>, repo: &Path, updates: &[PushUpdate], remote: Option<&str>, tools: ToolFolders, limit: usize) -> Option<PushScope> {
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
        } else if kind == "tree" {
            scope.trees.push(oid.clone());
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
        let added = added_by(&view, &work, tools)?;
        found.extend(added.listed.into_iter().map(|entry| (entry, Role::NewWork)));
        scope.links_not_held.extend(added.not_held);
        scope.work = work;
    }
    let mut served: Vec<(Listed, Role)> = Vec::new();
    for update in &live {
        let (tip, kind) = &kinds[&update.local_oid];
        if kind == "blob" {
            continue;
        }
        let held_before: Vec<String> = Some(&update.remote_oid).filter(|oid| !is_absent(oid) && held.contains(*oid)).cloned().into_iter().collect();
        let listed = match held_before.first() {
            Some(before) => view.fed(DIFF_TREE_BETWEEN.with(&[before, tip]), Vec::new()).map(|raw| diff_entries(&raw)),
            None => whole_tree(&view, tip, None),
        }?;
        let commit = if kind == "commit" { tip.clone() } else { String::new() };
        let is_new_there = kind == "commit" && held_before.is_empty();
        let ThroughLinks { listed, not_held } = with_names_through_links(&view, (tip.clone(), held_before), listed, tools)?;
        scope.links_not_held.extend(not_held.into_iter().filter(|_| !is_new_there));
        served.extend(listed.into_iter().map(|entry| (Listed { commit: commit.clone(), ..entry }, Role::Served)));
    }
    found.extend(served);
    let Collected { entries, submodules, complete, .. } = collect(found, limit);
    (scope.entries, scope.submodules, scope.complete) = (entries, submodules, complete);
    Some(scope)
}

/// List what some commits a push carries add, each version given a role, up to a bound. Gives None
/// when git could not answer.
pub fn history_entries(git: &Git, pass: Option<&Pass>, repo: &Path, commits: &[CommitWithParents], role: Role, tools: ToolFolders, limit: usize) -> Option<Collected> {
    if commits.is_empty() {
        return Some(Collected { complete: true, ..Collected::default() });
    }
    let ThroughLinks { listed, not_held } = added_by(&OwnView::new(git, pass, repo), commits, tools)?;
    Some(Collected { links_not_held: not_held, ..collect(listed.into_iter().map(|entry| (entry, role)), limit) })
}

/// List what each commit adds against its first parent, by every name a link gives it too.
fn added_by(view: &OwnView, commits: &[CommitWithParents], tools: ToolFolders) -> Option<ThroughLinks> {
    let mut added = diff_entries(&introduced_by(view, commits)?);
    let linked = through_links(view, commits, added.iter(), tools)?;
    if !linked.listed.is_empty() {
        added.extend(linked.listed);
        let place_of: HashMap<&String, usize> = commits.iter().enumerate().map(|(at, (commit, _))| (commit, at)).collect();
        added.sort_by_key(|entry| place_of.get(&entry.commit).copied());
    }
    Some(ThroughLinks { listed: added, not_held: linked.not_held })
}

/// Add to what one commit or tree holds and another one does not every name a link gives there.
fn with_names_through_links(view: &OwnView, pair: CommitWithParents, listed: Vec<Listed>, tools: ToolFolders) -> Option<ThroughLinks> {
    let mut listed: Vec<Listed> = listed.into_iter().map(|entry| Listed { commit: pair.0.clone(), ..entry }).collect();
    let linked = through_links(view, &[pair], listed.iter(), tools)?;
    listed.extend(linked.listed);
    Some(ThroughLinks { listed, not_held: linked.not_held })
}

fn merges_among(commits: &[CommitWithParents]) -> Vec<String> {
    commits.iter().filter(|(_, parents)| parents.len() > 1).map(|(commit, _)| commit.clone()).collect()
}

/// List the commits the tips reach and the excluded ids do not, each with its parents. Gives None when git could not answer.
pub fn commits_reached(git: &Git, pass: Option<&Pass>, repo: &Path, tips: &[String], exclude: &[String]) -> Option<Vec<CommitWithParents>> {
    commits_between(&OwnView::new(git, pass, repo), tips, exclude, None)
}

/// Sort what refs point at into the commits they name and the file versions a tree or file they name holds, up to a bound. Gives None
/// when git could not answer.
pub fn tip_versions(git: &Git, pass: Option<&Pass>, repo: &Path, oids: &[String], tools: ToolFolders, limit: usize) -> Option<(Vec<String>, Collected)> {
    let view = OwnView::new(git, pass, repo);
    let kinds = peeled(&view, oids)?;
    let (mut commits, mut found): (Vec<String>, Vec<(Listed, Role)>) = (Vec::new(), Vec::new());
    let mut met = std::collections::HashSet::new();
    for oid in oids.iter().filter(|oid| met.insert(oid.as_str())) {
        let (target, kind) = &kinds[oid];
        if kind == "commit" {
            if !commits.contains(target) {
                commits.push(target.clone());
            }
        } else if kind == "blob" {
            let listed = Listed { commit: String::new(), mode: b"100644".to_vec(), oid: target.clone(), status: b'A', path: target.as_str().into() };
            found.push((listed, Role::History));
        } else {
            let listed = with_names_through_links(&view, (target.clone(), Vec::new()), whole_tree(&view, target, None)?, tools)?.whole()?;
            found.extend(listed.into_iter().map(|entry| (Listed { commit: String::new(), ..entry }, Role::History)));
        }
    }
    Some((commits, collect(found, limit)))
}
