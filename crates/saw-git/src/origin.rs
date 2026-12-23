//! Names the GitHub repository a checkout's `origin` remote points at.

use std::path::Path;
use std::sync::LazyLock;

use saw_platform::programs::Finished;
use saw_utils::characters::is_space;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::decoded_text;

use crate::calls::{REMOTE_ORIGIN_URL, SYMBOLIC_REF_ORIGIN_HEAD};
use crate::{Git, Request};

static GITHUB_ADDRESS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?$"));

/// Read `owner/name` from a GitHub SSH or HTTPS address, none for an address elsewhere.
pub fn slug_from_url(url: &str) -> Option<String> {
    let pattern = GITHUB_ADDRESS.as_ref().ok()?;
    let found = pattern.search(url.trim_matches(is_space)).ok()??;
    found.group(1).map(String::from)
}

/// Read the address of a checkout's `origin` remote, none when it has none or git could not say.
pub fn origin_url(git: &Git, repo: &Path) -> Option<String> {
    let request = Request::new(Some(repo), REMOTE_ORIGIN_URL.call());
    let done = git.run(&request).ok().filter(Finished::succeeded)?;
    Some(decoded_text(&done.stdout).trim_matches(is_space).to_string()).filter(|url| !url.is_empty())
}

/// Name the GitHub repository the `origin` remote of a checkout points at, none when it has no
/// such remote or git could not say.
pub fn origin_slug(git: &Git, repo: &Path) -> Option<String> {
    slug_from_url(&origin_url(git, repo)?)
}

/// Name the origin's default branch, `main` when the origin names none.
pub fn default_branch(git: &Git, repo: &Path) -> String {
    let done = git.run(&Request::new(Some(repo), SYMBOLIC_REF_ORIGIN_HEAD.call())).ok().filter(Finished::succeeded);
    let named = done.map(|done| decoded_text(&done.stdout).trim_matches(is_space).to_string()).unwrap_or_default();
    named.strip_prefix("refs/remotes/origin/").filter(|branch| !branch.is_empty()).unwrap_or("main").to_string()
}
