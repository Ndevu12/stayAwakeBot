//! Names the GitHub repository a checkout's `origin` remote points at.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::characters::is_space;
use saw_utils::program_text::decoded_text;

use crate::calls::{REMOTE_ORIGIN_URL, SYMBOLIC_REF_ORIGIN_HEAD};
use crate::remote::host_and_path;
use crate::{Git, Request};

/// GitHub's host. Its subdomains are GitHub's too.
const GITHUB: &str = "github.com";
/// The host of GitHub's gists.
const GISTS: &str = "gist.github.com";

/// Read `owner/name` from an address that leads git to GitHub, none for any other address or a folder.
pub fn slug_from_url(url: &str) -> Option<String> {
    let (host, path) = host_and_path(url.trim_matches(is_space))?;
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    let slug = path.strip_suffix(".git").filter(|named| !named.ends_with('/')).unwrap_or(path);
    let is_repository = slug.split_once('/').is_some_and(|(owner, name)| is_plain_name(owner) && is_plain_name(name));
    (is_github(host) && is_repository).then(|| slug.to_string())
}

/// Tell whether a host is GitHub's and holds repositories.
fn is_github(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    is_plain_name(&host) && host != GISTS && host.strip_suffix(GITHUB).is_some_and(|before| before.is_empty() || before.ends_with('.'))
}

/// Tell whether text is a name of ASCII letters, digits, `.`, `-` and `_`, and no folder's `.` or `..`.
fn is_plain_name(text: &str) -> bool {
    !matches!(text, "" | "." | "..") && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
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
