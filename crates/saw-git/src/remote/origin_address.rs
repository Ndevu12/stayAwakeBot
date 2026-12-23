//! Reads the addresses a checkout's `origin` remote names that git may be pointed at.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::calls::{REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR, REMOTE_ORIGIN_URL_OF_THE_OPERATOR};
use crate::{Call, Git, Request};

/// Tell whether git may be pointed at an address: HTTPS or SSH, in its URL or its `user@host:path` form.
pub fn reachable_address(url: &str) -> bool {
    if url.starts_with('-') || url.contains('\n') {
        return false;
    }
    if let Some((scheme, _)) = url.split_once("://") {
        return matches!(scheme.to_ascii_lowercase().as_str(), "https" | "ssh");
    }
    let (before, _) = url.split_once(':').unwrap_or_default();
    !before.is_empty() && before.contains('@') && !before.contains('/')
}

/// Read the address git itself fetches the `origin` remote from, none when git may not be pointed at it.
pub fn origin_address(git: &Git, repo: &Path) -> Option<String> {
    first_reachable(git, repo, REMOTE_ORIGIN_URL_OF_THE_OPERATOR.call())
}

/// Read the address git itself pushes the `origin` remote to, none when git may not be pointed at it.
pub fn origin_push_address(git: &Git, repo: &Path) -> Option<String> {
    first_reachable(git, repo, REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR.call())
}

/// Build the settings that make git reach an address as it is written, past the address rules in the operator's settings.
pub(super) fn reached_as_written(url: &str) -> Vec<(String, String)> {
    ["insteadOf", "pushInsteadOf"].map(|rule| (format!("url.{url}.{rule}"), url.to_string())).to_vec()
}

fn first_reachable(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    let url = decoded_text(&done.stdout).lines().next()?.trim().to_string();
    reachable_address(&url).then_some(url)
}
