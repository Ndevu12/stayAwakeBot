//! Moves branches onto rebuilt history by compare-and-swap, the checkout holding each following
//! it, and puts them back when a move fails part way.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::governed::apply::after_the_index::update_refs;
use crate::working_tree::changes_in_the_way::changes_in_the_way;
use crate::working_tree::prepared_move::{HeldBefore, PreparedMove};
use crate::working_tree::uncommitted::uncommitted_paths;
use crate::write::checkouts::checked_out_at;

const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// A branch to move: its name, the tip the rebuild replayed it from, and the tip it must still be at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchHead {
    pub name: String,
    pub replayed_tip: String,
    pub expected: String,
}

/// The uncommitted work a checkout keeps across a move: the paths it keeps, a record to fill with
/// what the checkout held before, and what an earlier move recorded when undoing that move.
#[derive(Default)]
pub struct KeptWork<'a> {
    pub keep: Option<&'a BTreeSet<Vec<u8>>>,
    pub record: Option<&'a mut HeldBefore>,
    pub restore: Option<&'a HeldBefore>,
}

/// A branch was moved and could not be put back: the repository is in neither state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFailed {
    pub unrestored: Vec<String>,
    pub moved: BTreeMap<String, String>,
}

/// Give the working tree that has `branch` checked out, None when no checkout has it.
pub fn checkout_holding(git: &Git, repo: &Path, branch: &str) -> std::io::Result<Option<PathBuf>> {
    Ok(checked_out_at(git, repo, branch)?.map(|checkout| checkout.worktree))
}

/// Move `branch` from `old` to `new` by compare-and-swap with the checkout holding it following and
/// keeping `kept` work, telling whether it moved, and an error when a failed move could not be undone.
#[allow(clippy::too_many_arguments)]
pub fn point_branch_at(git: &Git, scratch: &Scratch, repo: &Path, branch: &str, new: &str, old: &str, kept: KeptWork) -> Result<bool, UnwindFailed> {
    let Ok(holder) = checked_out_at(git, repo, branch) else { return Ok(false) };
    let reference = format!("refs/heads/{branch}");
    let Some(holder) = holder else { return Ok(update_refs(git, repo, &[(reference, new.into(), old.into())])) };
    let carried = match kept.keep {
        Some(keep) => match carried_across(git, scratch, &holder.worktree, new, keep) {
            Some(carried) => carried,
            None => return Ok(false),
        },
        None => BTreeSet::new(),
    };
    let Some(before) = uncommitted(git, scratch, &holder.worktree) else { return Ok(false) };
    if kept.keep.is_none() && !before.is_empty() {
        return Ok(false);
    }
    let mut prepared = PreparedMove::new(git, scratch, &holder.worktree, &holder.git_dir, old, new);
    prepared.keep = carried;
    prepared.restore = kept.restore.cloned();
    if !prepared.prepare() {
        return Ok(false);
    }
    if let Some(record) = kept.record {
        *record = prepared.held_before.clone();
    }
    if !update_refs(git, repo, &[(reference.clone(), new.into(), old.into())]) {
        return Ok(false);
    }
    if prepared.apply(None) {
        return Ok(true);
    }
    if update_refs(git, repo, &[(reference, old.into(), new.into())]) && prepared.undo(&before) {
        return Ok(false);
    }
    Err(UnwindFailed { unrestored: vec![branch.to_string()], moved: BTreeMap::from([(branch.to_string(), new.to_string())]) })
}

/// Give the paths a checkout keeps across a move to `new`: those `keep` names and those already
/// matching it, None when work outside `keep` is in the way.
fn carried_across(git: &Git, scratch: &Scratch, worktree: &Path, new: &str, keep: &BTreeSet<Vec<u8>>) -> Option<BTreeSet<Vec<u8>>> {
    let place = scratch.new_dir("repositories to compare files in", None).ok()?;
    let in_way = changes_in_the_way(git, worktree, new, &place);
    scratch.release_path(&place);
    let in_way = in_way.filter(|in_way| in_way.blocking.is_empty() && in_way.carryable.iter().all(|path| keep.contains(path)))?;
    Some(keep.iter().chain(&in_way.carryable).chain(&in_way.already).cloned().collect())
}

/// Move every branch to the tip rebuilt from its replayed tip, keeping `keep` work and recording
/// what each checkout held before, giving None when a move fails and every branch already moved is put back.
#[allow(clippy::too_many_arguments)]
pub fn point_branches(git: &Git, scratch: &Scratch, repo: &Path, heads: &[BranchHead], new_tips: &BTreeMap<String, String>, keep: &BTreeMap<String, BTreeSet<Vec<u8>>>, mut held_before: Option<&mut BTreeMap<String, HeldBefore>>) -> Result<Option<BTreeMap<String, String>>, UnwindFailed> {
    let mut moved: Vec<(String, String)> = Vec::new();
    for head in heads {
        let Some(new_tip) = new_tips.get(&head.replayed_tip).filter(|tip| !tip.is_empty()) else { continue };
        let record = held_before.as_deref_mut().map(|held_before| held_before.entry(head.name.clone()).or_default());
        let kept = KeptWork { keep: keep.get(&head.name), record, restore: None };
        if !point_branch_at(git, scratch, repo, &head.name, new_tip, &head.expected, kept)? {
            let failed: Vec<String> = moved.iter().map(|(name, _)| name.clone()).collect();
            let moved: BTreeMap<String, String> = moved.into_iter().collect();
            let unrestored = restore_branches(git, scratch, repo, heads, &moved, &failed, keep, held_before.as_deref());
            if !unrestored.is_empty() {
                return Err(UnwindFailed { unrestored, moved });
            }
            return Ok(None);
        }
        moved.push((head.name.clone(), new_tip.clone()));
    }
    Ok(Some(moved.into_iter().collect()))
}

/// Put each `failed` branch and its staged kept work back to its captured tip, deleting one the
/// rebuild created, and give the names it could not restore.
#[allow(clippy::too_many_arguments)]
pub fn restore_branches(git: &Git, scratch: &Scratch, repo: &Path, heads: &[BranchHead], moved: &BTreeMap<String, String>, failed: &[String], keep: &BTreeMap<String, BTreeSet<Vec<u8>>>, held_before: Option<&BTreeMap<String, HeldBefore>>) -> Vec<String> {
    let mut unrestored = Vec::new();
    for name in failed {
        let (Some(new_tip), Some(head)) = (moved.get(name).filter(|tip| !tip.is_empty()), heads.iter().rev().find(|head| head.name == *name)) else { continue };
        let restored = if head.expected == NO_COMMIT {
            update_refs(git, repo, &[(format!("refs/heads/{name}"), String::new(), new_tip.clone())])
        } else {
            let kept = KeptWork { keep: keep.get(name), record: None, restore: held_before.and_then(|held_before| held_before.get(name)) };
            point_branch_at(git, scratch, repo, name, &head.expected, new_tip, kept).unwrap_or(false)
        };
        if !restored {
            unrestored.push(name.clone());
        }
    }
    unrestored
}

/// Tell whether a checkout holds anything its HEAD does not: yes when it cannot be read.
pub fn is_dirty(git: &Git, scratch: &Scratch, worktree: &Path) -> bool {
    uncommitted(git, scratch, worktree).is_none_or(|paths| !paths.is_empty())
}

/// List what the checkout holds differently from its HEAD, None when git could not say.
pub fn uncommitted(git: &Git, scratch: &Scratch, worktree: &Path) -> Option<Vec<Vec<u8>>> {
    let place = scratch.new_dir("a repository to compare files in", None).ok()?;
    let found = uncommitted_paths(git, worktree, &place.join("repo.git"));
    scratch.release_path(&place);
    found
}
