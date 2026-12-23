//! Names the GitHub repository a checkout's `origin` remote points at.

use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::characters::is_space;
use saw_utils::program_text::decoded_text;

use crate::calls::{CONFIG_MATCHING, REMOTE_ORIGIN_URL, REMOTE_ORIGIN_URL_OF_THE_OPERATOR, SYMBOLIC_REF_ORIGIN_HEAD};
use crate::remote::{host_and_path, host_behind, ssh_place};
use crate::{Call, Git, Request};

/// GitHub's host. Its subdomains are GitHub's too.
const GITHUB: &str = "github.com";
/// The host of GitHub's gists.
const GISTS: &str = "gist.github.com";

/// Read `owner/name` from an address that leads git to GitHub, none for any other address or a folder.
pub fn slug_from_url(url: &str) -> Option<String> {
    let (host, path) = host_and_path(url.trim_matches(is_space))?;
    is_github(host).then(|| repository_at(path)).flatten()
}

/// Read `owner/name` from an SSH address whose host is a name the operator's SSH settings give GitHub.
fn slug_by_ssh_name(git: &Git, repo: &Path, url: &str) -> Option<String> {
    let place = ssh_place(url).filter(|place| is_plain_name(place.name) && place.user.is_none_or(is_plain_name))?;
    let slug = repository_at(place.path).filter(|_| !names_an_ssh_command(git, repo))?;
    is_github(&host_behind(&place, &git.inherited)?).then_some(slug)
}

/// Tell whether git's settings or the environment name the ssh command git runs.
fn names_an_ssh_command(git: &Git, repo: &Path) -> bool {
    let in_the_environment = ["GIT_SSH_COMMAND", "GIT_SSH"].iter().any(|name| git.inherited.get(&OsString::from(name)).is_some_and(|command| !command.is_empty()));
    let read = || git.run(&Request::new(Some(repo), CONFIG_MATCHING.with(&["^core\\.sshcommand$"])));
    in_the_environment || !read().is_ok_and(|done| done.code == Some(1))
}

/// Read `owner/name` from the path of a repository on GitHub.
fn repository_at(path: &str) -> Option<String> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    let slug = path.strip_suffix(".git").filter(|named| !named.ends_with('/')).unwrap_or(path);
    slug.split_once('/').filter(|(owner, name)| is_plain_name(owner) && is_plain_name(name)).map(|_| slug.to_string())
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
    address_read(git, repo, REMOTE_ORIGIN_URL.call())
}

fn address_read(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    Some(decoded_text(&done.stdout).trim_matches(is_space).to_string()).filter(|url| !url.is_empty())
}

/// Name the GitHub repository the `origin` remote of a checkout points at, none when it has no
/// such remote or git could not say.
pub fn origin_slug(git: &Git, repo: &Path) -> Option<String> {
    slug_from_url(&origin_url(git, repo)?).or_else(|| {
        let url = address_read(git, repo, REMOTE_ORIGIN_URL_OF_THE_OPERATOR.call())?;
        slug_from_url(&url).or_else(|| slug_by_ssh_name(git, repo, &url))
    })
}

/// Name the origin's default branch, `main` when the origin names none.
pub fn default_branch(git: &Git, repo: &Path) -> String {
    let done = git.run(&Request::new(Some(repo), SYMBOLIC_REF_ORIGIN_HEAD.call())).ok().filter(Finished::succeeded);
    let named = done.map(|done| decoded_text(&done.stdout).trim_matches(is_space).to_string()).unwrap_or_default();
    named.strip_prefix("refs/remotes/origin/").filter(|branch| !branch.is_empty()).unwrap_or("main").to_string()
}
