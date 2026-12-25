//! Reads what a rebase in progress in the open folder has left to do.

use std::path::Path;

use crate::Git;
use crate::attributes::regular_file;
use saw_platform::files::presence::anything_at;

use super::forms::{only_picks, picks_in};
use super::restore::git_dir_of;
use super::LARGEST_STATE_FILE;

const CANNOT_BE_CHECKED: &str = "the rest of this rebase cannot be checked";
const MOST_ONTO_BYTES: u64 = 4096;

/// What a rebase in the open folder has left: none in progress, a sentence for unreadable state, or
/// what it replays onto, the picks left and whether its todo holds nothing but picks.
#[derive(Debug, Clone, PartialEq)]
pub enum RebaseLeft {
    NoneInProgress,
    Unreadable(&'static str),
    Left { onto: String, picks: Vec<String>, only_picks: bool },
}

/// Read what a rebase in progress in the open folder has left to do.
pub fn rebase_left(git: &Git, repo: &Path) -> RebaseLeft {
    let Some(git_dir) = git_dir_of(git, repo) else { return RebaseLeft::Unreadable("the open folder is not a git checkout") };
    if anything_at(&git_dir.join("rebase-apply")) {
        return RebaseLeft::Unreadable(CANNOT_BE_CHECKED);
    }
    if !anything_at(&git_dir.join("rebase-merge")) {
        return RebaseLeft::NoneInProgress;
    }
    let onto = regular_file(&git_dir.join("rebase-merge").join("onto"), MOST_ONTO_BYTES);
    let todo = regular_file(&git_dir.join("rebase-merge").join("git-rebase-todo"), LARGEST_STATE_FILE);
    let (Some(onto), Some(todo)) = (onto, todo) else { return RebaseLeft::Unreadable(CANNOT_BE_CHECKED) };
    RebaseLeft::Left { onto: String::from_utf8_lossy(&onto).trim().to_string(), picks: picks_in(&todo), only_picks: only_picks(&todo) }
}
