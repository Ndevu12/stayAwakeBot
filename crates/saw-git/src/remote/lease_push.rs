//! Pushes a local branch's commit over a GitHub branch still at a known commit, or to a new branch,
//! from a bare repository saw owns that borrows the operator's objects.

use std::path::Path;
use std::time::Duration;

use saw_platform::sandbox::scratch::Scratch;

use super::{GithubCloner, Reach};
use crate::calls::{PUSH_GITHUB, PUSH_GITHUB_WITH_LEASE, REV_PARSE_REVISION};
use crate::governed::text_of;
use crate::history::{Borrowed, GitRepo};
use crate::{Call, Git, Request};

/// How long one push may take.
pub const PUSH_TIME_LIMIT: Duration = Duration::from_secs(180);

/// Push local `branch` over the remote branch only while that branch is still at `lease`. Gives
/// nothing, or what git said when the push was refused.
pub fn force_update_head(git: &Git, scratch: &Scratch, cloner: &GithubCloner<'_>, repo: &Path, slug: &str, branch: &str, lease: &str) -> Result<(), String> {
    if lease.trim().is_empty() {
        return Err("remote branch could not be read".to_string());
    }
    let lease = format!("{branch}:{lease}");
    pushed(git, scratch, cloner, repo, slug, branch, &|url, refspec| PUSH_GITHUB_WITH_LEASE.with(&[&lease, url, refspec]), branch)
}

/// Push local `branch` to a new remote branch `destination`, `branch` itself when none is given,
/// never overwriting one. Gives nothing, or what git said when the push was refused.
pub fn publish_head(git: &Git, scratch: &Scratch, cloner: &GithubCloner<'_>, repo: &Path, slug: &str, branch: &str, destination: Option<&str>) -> Result<(), String> {
    let target = destination.unwrap_or(branch);
    pushed(git, scratch, cloner, repo, slug, branch, &|url, refspec| PUSH_GITHUB.with(&[url, refspec]), target)
}

/// Push `branch`'s commit to `refs/heads/<target>` with the call `push_call` writes for an address and refspec.
#[allow(clippy::too_many_arguments)]
fn pushed(git: &Git, scratch: &Scratch, cloner: &GithubCloner<'_>, repo: &Path, slug: &str, branch: &str, push_call: &dyn Fn(&str, &str) -> Call, target: &str) -> Result<(), String> {
    let commit = text_of(git, &Request::new(Some(repo), REV_PARSE_REVISION.with(&[&format!("refs/heads/{branch}^{{commit}}")])));
    if commit.is_empty() {
        return Err(format!("no local branch '{branch}' to push"));
    }
    let operator = GitRepo::new(repo, git, None);
    let borrowed = Borrowed::borrow(&operator, scratch, None, None).ok().filter(Borrowed::lend_in_place).ok_or_else(|| "git push could not run".to_string())?;
    let refspec = format!("{commit}:refs/heads/{target}");
    let mut attempt = |reach: &Reach<'_>| {
        let request = Request { env: Some(reach.env), saw_settings: reach.settings, timeout: PUSH_TIME_LIMIT, ..Request::new(Some(borrowed.repository()), push_call(&reach.url, &refspec)) };
        cloner.runner().run(&request).ok()
    };
    match cloner.reach(slug, &mut attempt) {
        None => Err("git push could not run".to_string()),
        Some(done) if done.succeeded() => Ok(()),
        Some(done) => {
            let said = if done.stderr.is_empty() { done.stdout } else { done.stderr };
            Err(String::from_utf8_lossy(&said).trim().to_string())
        }
    }
}
