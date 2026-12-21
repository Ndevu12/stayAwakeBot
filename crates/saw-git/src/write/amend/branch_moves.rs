//! Moves branches onto rebuilt history by compare-and-swap, the checkout holding each following
//! it, and puts them back when a move fails part way.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::governed::apply::after_the_index::update_refs;
use crate::working_tree::prepared_move::PreparedMove;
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

/// Move `branch` from `old` to `new` by compare-and-swap with the checkout holding it following, telling
/// whether it moved, and an error when a failed move could not be undone.
pub fn point_branch_at(git: &Git, scratch: &Scratch, repo: &Path, branch: &str, new: &str, old: &str) -> Result<bool, UnwindFailed> {
    let Ok(holder) = checked_out_at(git, repo, branch) else { return Ok(false) };
    let reference = format!("refs/heads/{branch}");
    let Some(holder) = holder else { return Ok(update_refs(git, repo, &[(reference, new.into(), old.into())])) };
    let Some(before) = uncommitted(git, scratch, &holder.worktree) else { return Ok(false) };
    if !before.is_empty() {
        return Ok(false);
    }
    let mut prepared = PreparedMove::new(git, scratch, &holder.worktree, &holder.git_dir, old, new);
    if !prepared.prepare() {
        return Ok(false);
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

/// Move every branch to the tip the rebuild made from its replayed tip, giving None when a move fails
/// and every branch already moved is put back.
pub fn point_branches(git: &Git, scratch: &Scratch, repo: &Path, heads: &[BranchHead], new_tips: &BTreeMap<String, String>) -> Result<Option<BTreeMap<String, String>>, UnwindFailed> {
    let mut moved: Vec<(String, String)> = Vec::new();
    for head in heads {
        let Some(new_tip) = new_tips.get(&head.replayed_tip).filter(|tip| !tip.is_empty()) else { continue };
        if !point_branch_at(git, scratch, repo, &head.name, new_tip, &head.expected)? {
            let moved: BTreeMap<String, String> = moved.into_iter().collect();
            let failed: Vec<String> = moved.keys().cloned().collect();
            let unrestored = restore_branches(git, scratch, repo, heads, &moved, &failed);
            if !unrestored.is_empty() {
                return Err(UnwindFailed { unrestored, moved });
            }
            return Ok(None);
        }
        moved.push((head.name.clone(), new_tip.clone()));
    }
    Ok(Some(moved.into_iter().collect()))
}

/// Put each `failed` branch back to the tip it was captured at, deleting one the rebuild created;
/// gives the names it could not restore.
pub fn restore_branches(git: &Git, scratch: &Scratch, repo: &Path, heads: &[BranchHead], moved: &BTreeMap<String, String>, failed: &[String]) -> Vec<String> {
    let mut unrestored = Vec::new();
    for name in failed {
        let (Some(new_tip), Some(head)) = (moved.get(name).filter(|tip| !tip.is_empty()), heads.iter().rev().find(|head| head.name == *name)) else { continue };
        let restored = if head.expected == NO_COMMIT {
            update_refs(git, repo, &[(format!("refs/heads/{name}"), String::new(), new_tip.clone())])
        } else {
            point_branch_at(git, scratch, repo, name, &head.expected, new_tip).unwrap_or(false)
        };
        if !restored {
            unrestored.push(name.clone());
        }
    }
    unrestored
}

/// List what the checkout holds differently from its HEAD, None when git could not say.
fn uncommitted(git: &Git, scratch: &Scratch, worktree: &Path) -> Option<Vec<Vec<u8>>> {
    let place = scratch.new_dir("a repository to compare files in", None).ok()?;
    let found = uncommitted_paths(git, worktree, &place.join("repo.git"));
    scratch.release_path(&place);
    found
}
