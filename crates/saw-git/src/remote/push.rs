//! Pushes a fix branch to a GitHub repository over HTTPS, and writes its commit to a patch, both from
//! a repository saw owns that borrows the operator's objects, with no hook of the operator's run.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::sandbox::scratch::Scratch;

use super::{GithubToken, HTTPS_VARIABLES, clone_url, https_settings};
use crate::calls::{FORMAT_PATCH_ONE, PUSH_GITHUB};
use crate::history::deliveries::commit_named;
use crate::history::{Borrowed, GitRepo};
use crate::saw_settings::SawSettings;
use crate::{Git, Request};

/// How long one push may take.
pub const PUSH_TIME_LIMIT: Duration = Duration::from_secs(180);

/// Find a local branch's commit and lend the repository's objects to a bare repository of saw's.
fn borrowed_branch<'a>(git: &'a Git, scratch: &'a Scratch, repo: &Path, branch: &str) -> Result<(Borrowed<'a>, String), String> {
    let operator = GitRepo::new(repo, git, None);
    let commit = commit_named(&operator, &format!("refs/heads/{branch}"));
    if commit.is_empty() {
        return Err(format!("no local branch '{branch}' to push"));
    }
    let borrowed = borrowed(git, scratch, repo)?;
    Ok((borrowed, commit))
}

/// Give a GitHub repository's HTTPS address, the variables and the settings git reaches it with.
pub(crate) fn github_https(git: &Git, slug: &str, token: Option<&GithubToken>) -> (String, BTreeMap<OsString, OsString>, SawSettings) {
    let url = clone_url(slug);
    let settings = https_settings(&url, token);
    let mut env = git.inherited.clone();
    env.extend(HTTPS_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
    (url, env, settings)
}

/// Lend a repository's objects to a bare repository of saw's, to push from with no hook of the operator's.
pub(crate) fn borrowed<'a>(git: &'a Git, scratch: &'a Scratch, repo: &Path) -> Result<Borrowed<'a>, String> {
    Borrowed::borrow(&GitRepo::new(repo, git, None), scratch, None, None).map_err(|_| "git push could not run".to_string())
}

/// Push a local branch's commit to the same branch of a GitHub repository, never overwriting it.
/// Gives nothing, or what git said when the push was refused.
pub fn push_branch(git: &Git, scratch: &Scratch, repo: &Path, slug: &str, branch: &str, token: Option<&GithubToken>) -> Result<(), String> {
    let (borrowed, commit) = borrowed_branch(git, scratch, repo, branch)?;
    let (url, env, settings) = github_https(git, slug, token);
    let refspec = format!("{commit}:refs/heads/{branch}");
    let call = PUSH_GITHUB.with(&[&url, &refspec]);
    let request = Request { env: Some(&env), saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(Some(borrowed.repository()), call) };
    match git.run(&request) {
        Ok(done) if done.succeeded() => Ok(()),
        Ok(done) => {
            let said = if done.stderr.is_empty() { done.stdout } else { done.stderr };
            Err(String::from_utf8_lossy(&said).trim().to_string())
        }
        Err(error) => Err(format!("git push could not run: {error}")),
    }
}

/// Write a local branch's commit to a patch `git am` takes, or none when git writes nothing.
pub fn branch_patch(git: &Git, scratch: &Scratch, repo: &Path, branch: &str) -> Option<String> {
    let (borrowed, commit) = borrowed_branch(git, scratch, repo, branch).ok()?;
    let request = Request::new(Some(borrowed.repository()), FORMAT_PATCH_ONE.with(&[&commit]));
    let patch = String::from_utf8(git.output(&request).ok()?).ok()?;
    (!patch.trim().is_empty()).then_some(patch)
}
