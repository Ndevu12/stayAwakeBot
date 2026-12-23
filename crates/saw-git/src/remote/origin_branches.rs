//! Lists and deletes branches on a checkout's origin over git's own transport and the operator's own login to it.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use super::origin_address::{origin_address, origin_push_address, reached_as_written};
use super::PUSH_TIME_LIMIT;
use crate::branch_deletion::BranchTip;
use super::{leased, listed_tips};
use crate::calls::{LS_REMOTE_HEADS, PUSH_DELETE};
use crate::history::{Borrowed, GitRepo};
use crate::saw_settings::SawSettings;
use crate::{Git, Request};

/// List the origin's branches whose names start with the prefix, with their commits, sorted by name, or none when git could not.
pub fn origin_branches_starting(git: &Git, repo: &Path, prefix: &str) -> Option<Vec<BranchTip>> {
    let url = origin_address(git, repo)?;
    let call = LS_REMOTE_HEADS.with(&[&url, &format!("{prefix}*")]);
    let settings = SawSettings::new(reached_as_written(&url));
    let request = Request { saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(None, call) };
    let done = git.run(&request).ok().filter(|done| done.succeeded())?;
    Some(listed_tips(&decoded_text(&done.stdout)))
}

/// Delete a branch on the origin while it names the commit given, pushing from a repository saw owns. Tell whether git did.
pub fn delete_origin_branch(git: &Git, scratch: &Scratch, repo: &Path, tip: &BranchTip) -> bool {
    let Some(url) = origin_push_address(git, repo) else { return false };
    let Ok(borrowed) = Borrowed::borrow(&GitRepo::new(repo, git, None), scratch, None, None) else { return false };
    let settings = SawSettings::new(reached_as_written(&url));
    let call = PUSH_DELETE.with(&[&leased(tip), &url, &tip.name]);
    let request = Request { saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(Some(borrowed.path()), call) };
    git.run(&request).is_ok_and(|done| done.succeeded())
}
