//! Reads the addresses a checkout's `origin` remote names that git may be pointed at.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::calls::{CONFIG_MATCHING, REMOTE_ORIGIN_URL, REMOTE_PUSH_ADDRESSES};
use crate::{Call, Git, Request};

const ORIGIN_ADDRESS_SETTINGS: &str = r"^remote\.origin\.(url|pushurl)$";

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
    first_reachable(git, repo, REMOTE_ORIGIN_URL.call())
}

/// Read the address the `origin` remote pushes to, its push address before its own, none when git may not be pointed at it.
pub fn origin_push_address(git: &Git, repo: &Path) -> Option<String> {
    first_reachable(git, repo, REMOTE_PUSH_ADDRESSES.with(&["origin"]))
}

/// Tell whether the `origin` remote is set to push over SSH, its push address read before its own.
pub fn origin_pushes_over_ssh(git: &Git, repo: &Path) -> bool {
    let done = git.run(&Request::new(Some(repo), CONFIG_MATCHING.with(&[ORIGIN_ADDRESS_SETTINGS]))).ok();
    let listed = done.filter(Finished::succeeded).map(|done| decoded_text(&done.stdout)).unwrap_or_default();
    let set_to = |setting: &str| listed.lines().filter_map(|line| line.split_once(' ')).rfind(|(name, address)| *name == setting && !address.trim().is_empty()).map(|(_, address)| address.trim());
    set_to("remote.origin.pushurl").or_else(|| set_to("remote.origin.url")).is_some_and(|address| address.starts_with("git@") || address.starts_with("ssh://"))
}

fn first_reachable(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    let url = decoded_text(&done.stdout).lines().next()?.trim().to_string();
    reachable_address(&url).then_some(url)
}
