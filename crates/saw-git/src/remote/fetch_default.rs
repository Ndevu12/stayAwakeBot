//! Refreshes the origin's copy of one branch from a bare repository saw owns that borrows the
//! operator's objects, then carries the new objects and the remote-tracking ref back.

use std::ffi::OsString;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use super::{GithubCloner, HTTPS_VARIABLES, PUSH_TIME_LIMIT, Reach, clone_url, https_settings};
use super::origin_address::{origin_address, reached_exactly};
use crate::calls::{FETCH_ONE_BRANCH, UPDATE_REFS_IN_A_COPY};
use crate::governed::apply::after_the_index::update_refs;
use crate::history::deliveries::commit_named;
use crate::history::{Borrowed, GitRepo};
use crate::origin::origin_slug;
use crate::transfer::{Carry, adopt_objects};
use crate::{Git, Request};

/// Refresh `refs/remotes/origin/<branch>`, over each way a cloner reaches a GitHub origin when one is given,
/// else from the origin's address. Tells whether it was refreshed.
pub fn fetch_origin_branch(git: &Git, scratch: &Scratch, repo: &Path, branch: &str, cloner: Option<&GithubCloner<'_>>) -> bool {
    let on_github = cloner.and_then(|cloner| Some((cloner, origin_slug(git, repo)?)));
    let Some(url) = origin_address(git, repo).or_else(|| on_github.as_ref().map(|(_, slug)| clone_url(slug))) else { return false };
    let tracking = format!("refs/remotes/origin/{branch}");
    let operator = GitRepo::new(repo, git, None);
    let before = commit_named(&operator, &tracking);
    let Some(borrowed) = Borrowed::borrow(&operator, scratch, None, None).ok().filter(Borrowed::lend_in_place) else { return false };
    let copy = borrowed.path();
    if !before.is_empty() {
        let mut request = Request::new(Some(copy), UPDATE_REFS_IN_A_COPY.call());
        request.stdin = Some(format!("create {tracking} {before}\n").into_bytes());
        if !git.run(&request).is_ok_and(|done| done.succeeded()) {
            return false;
        }
    }
    let refspec = format!("{branch}:{tracking}");
    let mut fetch = |reach: &Reach<'_>| {
        let call = FETCH_ONE_BRANCH.with(&[&reach.url, &refspec]);
        git.run(&Request { env: Some(reach.env), saw_settings: reach.settings, timeout: PUSH_TIME_LIMIT, ..Request::new(Some(copy), call) }).ok()
    };
    let fetched = match on_github {
        Some((cloner, slug)) => cloner.reach(&slug, &mut fetch),
        None => {
            let mut env = git.inherited.clone();
            env.extend(HTTPS_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
            let settings = https_settings(&url, None).and(reached_exactly(&url));
            fetch(&Reach { url, env: &env, settings: Some(&settings) })
        }
    };
    if !fetched.is_some_and(|done| done.succeeded()) {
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
