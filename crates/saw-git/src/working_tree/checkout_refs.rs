//! Reads the branch a checkout is on and the commits its stash keeps.

use std::path::Path;

use crate::calls::{REV_LIST_STASH, REV_PARSE_QUIETLY, SYMBOLIC_REF_HEAD};
use crate::{Call, Git, Request};
use saw_platform::programs::Finished;
use saw_utils::program_text::{decoded_text, words};

fn ran(git: &Git, repo: &Path, call: Call) -> Option<Finished> {
    git.run(&Request::new(Some(repo), call)).ok()
}

/// Name the branch the checkout is on in full, a tag of the same name aside, empty when HEAD names none, None when git could not run.
pub fn current_branch(git: &Git, repo: &Path) -> Option<String> {
    let done = ran(git, repo, SYMBOLIC_REF_HEAD.call())?;
    let named = if done.succeeded() { decoded_text(&done.stdout).trim().to_string() } else { String::new() };
    Some(named.strip_prefix("refs/heads/").map_or_else(|| named.clone(), str::to_string))
}

/// List the commit of each stash entry, newest first, None when git could not list them.
pub fn stash_entries(git: &Git, repo: &Path) -> Option<Vec<String>> {
    if !ran(git, repo, REV_PARSE_QUIETLY.with(&["refs/stash"]))?.succeeded() {
        return Some(Vec::new());
    }
    let listing = ran(git, repo, REV_LIST_STASH.call()).filter(Finished::succeeded)?;
    Some(words(&decoded_text(&listing.stdout)).into_iter().map(str::to_string).collect())
}
