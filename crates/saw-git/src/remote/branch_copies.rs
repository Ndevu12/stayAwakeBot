//! Lists and deletes a GitHub repository's branches over HTTPS, the deletion pushed from a repository saw owns.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use super::GithubToken;
use super::push::{PUSH_TIME_LIMIT, borrowed, github_https};
use crate::calls::{LS_REMOTE_GITHUB_HEADS, PUSH_GITHUB_DELETE};
use crate::{Git, Request};

/// List a GitHub repository's branches whose names start with the prefix, sorted, or none when git could not.
pub fn github_branches_starting(git: &Git, slug: &str, prefix: &str, token: Option<&GithubToken>) -> Option<Vec<String>> {
    let (url, env, settings) = github_https(git, slug, token);
    let call = LS_REMOTE_GITHUB_HEADS.with(&[&url, &format!("{prefix}*")]);
    let request = Request { env: Some(&env), saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(None, call) };
    let done = git.run(&request).ok().filter(|done| done.succeeded())?;
    let mut names: Vec<String> = decoded_text(&done.stdout)
        .lines()
        .filter_map(|line| line.split_once("refs/heads/").map(|(_, name)| name.trim().to_string()))
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// Delete a branch of a GitHub repository, pushing from a repository saw owns. Tell whether git did.
pub fn delete_github_branch(git: &Git, scratch: &Scratch, repo: &Path, slug: &str, branch: &str, token: Option<&GithubToken>) -> bool {
    let Ok(borrowed) = borrowed(git, scratch, repo) else { return false };
    let (url, env, settings) = github_https(git, slug, token);
    let call = PUSH_GITHUB_DELETE.with(&[&url, branch]);
    let request = Request { env: Some(&env), saw_settings: Some(&settings), timeout: PUSH_TIME_LIMIT, ..Request::new(Some(borrowed.repository()), call) };
    git.run(&request).is_ok_and(|done| done.succeeded())
}
