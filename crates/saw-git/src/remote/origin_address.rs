//! Reads the addresses a checkout's `origin` remote names that git may be pointed at.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::calls::{REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR, REMOTE_ORIGIN_URL, REMOTE_ORIGIN_URL_OF_THE_OPERATOR, REMOTE_PUSH_ADDRESSES};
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

/// Read the address the `origin` remote fetches from, none when git may not be pointed at it.
pub fn origin_address(git: &Git, repo: &Path) -> Option<String> {
    first_reachable(git, repo, REMOTE_ORIGIN_URL.call()).or_else(|| first_reachable(git, repo, REMOTE_ORIGIN_URL_OF_THE_OPERATOR.call()))
}

/// Read the address the `origin` remote pushes to, its push address before its own, none when git may not be pointed at it.
pub fn origin_push_address(git: &Git, repo: &Path) -> Option<String> {
    first_reachable(git, repo, REMOTE_PUSH_ADDRESSES.with(&["origin"])).or_else(|| first_reachable(git, repo, REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR.call()))
}

fn first_reachable(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    let url = decoded_text(&done.stdout).lines().next()?.trim().to_string();
    reachable_address(&url).then_some(url)
}
