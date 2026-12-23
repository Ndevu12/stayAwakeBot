//! Writes a branch's commit to a patch, from a bare repository saw owns that borrows the operator's objects.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::calls::FORMAT_PATCH_ONE;
use crate::history::deliveries::commit_named;
use crate::history::{Borrowed, GitRepo};
use crate::{Git, Request};

/// Write a local branch's commit to a patch `git am` takes, or none when git writes nothing.
pub fn branch_patch(git: &Git, scratch: &Scratch, repo: &Path, branch: &str) -> Option<String> {
    let operator = GitRepo::new(repo, git, None);
    let commit = commit_named(&operator, &format!("refs/heads/{branch}"));
    if commit.is_empty() {
        return None;
    }
    let borrowed = Borrowed::borrow(&operator, scratch, None, None).ok().filter(Borrowed::lend_in_place)?;
    let request = Request::new(Some(borrowed.path()), FORMAT_PATCH_ONE.with(&[&commit]));
    let patch = String::from_utf8(git.output(&request).ok()?).ok()?;
    (!patch.trim().is_empty()).then_some(patch)
}
