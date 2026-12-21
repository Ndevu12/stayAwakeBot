//! Lists a checkout's branches under a name and deletes one that no checkout has checked out.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::calls::{FOR_EACH_REF_NAMES_AND_IDS_UNDER, UPDATE_REF_DELETE, WORKTREE_LIST};
use crate::{Call, Git, Request};

/// A local branch and the commit it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTip {
    pub name: String,
    pub commit: String,
}

/// List the local branches whose names start with the prefix, with their commits, sorted by name.
pub fn branches_starting(git: &Git, repo: &Path, prefix: &str) -> Vec<BranchTip> {
    let pattern = format!("refs/heads/{prefix}*");
    let Some(listed) = answer(git, repo, FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&[&pattern])) else { return Vec::new() };
    let mut tips: Vec<BranchTip> = listed
        .lines()
        .filter_map(|line| {
            let (reference, commit) = line.rsplit_once(' ')?;
            Some(BranchTip { name: reference.strip_prefix("refs/heads/")?.to_string(), commit: commit.to_string() })
        })
        .collect();
    tips.sort_by(|one, other| one.name.cmp(&other.name));
    tips.dedup();
    tips
}

/// Delete a local branch unless a checkout has it checked out or it moved, telling whether it is gone.
pub fn delete_unheld_branch(git: &Git, repo: &Path, tip: &BranchTip) -> bool {
    let Some(checkouts) = answer(git, repo, WORKTREE_LIST.call()) else { return false };
    let held = format!("branch refs/heads/{}", tip.name);
    if checkouts.lines().any(|line| line == held) {
        return false;
    }
    answer(git, repo, UPDATE_REF_DELETE.with(&[&format!("refs/heads/{}", tip.name), &tip.commit])).is_some()
}

fn answer(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    Some(decoded_text(&done.stdout))
}
