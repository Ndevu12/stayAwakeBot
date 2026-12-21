//! Refreshes the origin's copy of one branch from a bare repository saw owns that borrows the
//! operator's objects, then carries the new objects and the remote-tracking ref back.

use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use super::{HTTPS_VARIABLES, PUSH_TIME_LIMIT, https_settings};
use crate::calls::{FETCH_ONE_BRANCH, REMOTE_ORIGIN_URL, UPDATE_REFS_IN_A_COPY};
use crate::governed::apply::after_the_index::update_refs;
use crate::history::deliveries::commit_named;
use crate::history::{Borrowed, GitRepo};
use crate::transfer::{Carry, adopt_objects};
use crate::{Git, Request};

/// Tell whether git may be pointed at an address: HTTPS or SSH, in its URL or its `user@host:path` form.
fn reachable_address(url: &str) -> bool {
    if url.starts_with('-') || url.contains('\n') {
        return false;
    }
    if let Some((scheme, _)) = url.split_once("://") {
        return matches!(scheme.to_ascii_lowercase().as_str(), "https" | "ssh");
    }
    let (before, _) = url.split_once(':').unwrap_or_default();
    !before.is_empty() && before.contains('@') && !before.contains('/')
}

/// Read the address the `origin` remote names, none when git may not be pointed at it.
fn origin_address(git: &Git, repo: &Path) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), REMOTE_ORIGIN_URL.call())).ok().filter(Finished::succeeded)?;
    let url = decoded_text(&done.stdout).trim().to_string();
    reachable_address(&url).then_some(url)
}

/// Refresh `refs/remotes/origin/<branch>` from the origin's address. Tells whether it was refreshed.
pub fn fetch_origin_branch(git: &Git, scratch: &Scratch, repo: &Path, branch: &str) -> bool {
    let Some(url) = origin_address(git, repo) else { return false };
    let tracking = format!("refs/remotes/origin/{branch}");
    let operator = GitRepo::new(repo, git, None);
    let before = commit_named(&operator, &tracking);
    let Ok(borrowed) = Borrowed::borrow(&operator, scratch, None, None) else { return false };
    let copy = borrowed.repository();
    if !before.is_empty() {
        let mut request = Request::new(Some(copy), UPDATE_REFS_IN_A_COPY.call());
        request.stdin = Some(format!("create {tracking} {before}\n").into_bytes());
        if !git.run(&request).is_ok_and(|done| done.succeeded()) {
            return false;
        }
    }
    let settings = https_settings(&url, None);
    let mut env = git.inherited.clone();
    env.extend(HTTPS_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
    let refspec = format!("{branch}:{tracking}");
    let call = FETCH_ONE_BRANCH.with(&[&url, &refspec]);
    let request = Request { env: Some(&env), saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(Some(copy), call) };
    if !git.run(&request).is_ok_and(|done| done.succeeded()) {
        return false;
    }
    let after = commit_named(&GitRepo::new(copy, git, None), &tracking);
    if after.is_empty() || after == before {
        return !after.is_empty();
    }
    let known: Vec<String> = [before.clone()].into_iter().filter(|known| !known.is_empty()).collect();
    let carry = Carry { into: repo, from: copy, tips: std::slice::from_ref(&after), staged: &[], known: &known };
    adopt_objects(git, scratch, &carry).is_ok() && update_refs(git, repo, &[(tracking, after, before)])
}
