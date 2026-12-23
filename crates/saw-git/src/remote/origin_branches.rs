//! Lists and deletes branches on a checkout's origin over git's own transport and the operator's own login to it.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use super::origin_address::{origin_address, origin_push_address};
use super::PUSH_TIME_LIMIT;
use crate::calls::{LS_REMOTE_HEADS, PUSH_DELETE};
use crate::history::{Borrowed, GitRepo};
use crate::{Git, Request};

/// List the origin's branches whose names start with the prefix, sorted, or none when git could not.
pub fn origin_branches_starting(git: &Git, repo: &Path, prefix: &str) -> Option<Vec<String>> {
    let url = origin_address(git, repo)?;
    let call = LS_REMOTE_HEADS.with(&[&url, &format!("{prefix}*")]);
    let request = Request { timeout: PUSH_TIME_LIMIT, ..Request::new(None, call) };
    let done = git.run(&request).ok().filter(|done| done.succeeded())?;
    let mut names: Vec<String> = decoded_text(&done.stdout)
        .lines()
        .filter_map(|line| line.split_once("refs/heads/").map(|(_, name)| name.trim().to_string()))
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// Delete a branch on the origin, pushing from a repository saw owns. Tell whether git did.
pub fn delete_origin_branch(git: &Git, scratch: &Scratch, repo: &Path, branch: &str) -> bool {
    let Some(url) = origin_push_address(git, repo) else { return false };
    let Ok(borrowed) = Borrowed::borrow(&GitRepo::new(repo, git, None), scratch, None, None) else { return false };
    let request = Request { timeout: PUSH_TIME_LIMIT, ..Request::new(Some(borrowed.path()), PUSH_DELETE.with(&[&url, branch])) };
    git.run(&request).is_ok_and(|done| done.succeeded())
}
