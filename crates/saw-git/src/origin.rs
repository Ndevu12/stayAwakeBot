//! Names the GitHub repository a checkout's `origin` remote points at.

use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::characters::is_space;
use saw_utils::program_text::decoded_text;

use crate::calls::{CONFIG_MATCHING, REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR, REMOTE_ORIGIN_URL, REMOTE_ORIGIN_URL_OF_THE_OPERATOR, SYMBOLIC_REF_ORIGIN_HEAD};
use crate::remote::{clone_url, host_and_path, host_behind, ssh_place, ssh_url};
use crate::{Call, Git, Request};

/// GitHub's host. Its subdomains are GitHub's too.
const GITHUB: &str = "github.com";
/// The host of GitHub's gists.
const GISTS: &str = "gist.github.com";

/// List `owner/name` for each address the settings of a checkout give one of its remotes, whatever its host.
pub fn names_of_remotes(git: &Git, repo: &Path) -> Vec<String> {
    let read = git.run(&Request::new(Some(repo), CONFIG_MATCHING.with(&["^remote\\..*\\.(push)?url$"])));
    let listed = read.ok().filter(Finished::succeeded).map(|done| decoded_text(&done.stdout)).unwrap_or_default();
    listed.lines().filter_map(|line| line.split_once("url ")).filter_map(|(_, address)| name_at_the_end(address.trim_matches(is_space))).collect()
}

/// Read `owner/name` from the last two parts of an address.
fn name_at_the_end(address: &str) -> Option<String> {
    let address = address.trim_end_matches('/');
    let mut parts = address.strip_suffix(".git").unwrap_or(address).rsplit(['/', ':']).filter(|part| !part.is_empty());
    let (name, owner) = (parts.next()?, parts.next()?);
    Some(format!("{owner}/{name}"))
}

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
        let pushed_to = address_read(git, repo, REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR.call())?;
        let slug = slug_led_to(git, repo, &url)?;
        let pushed_there = pushed_to == url || slug_led_to(git, repo, &pushed_to).as_ref() == Some(&slug);
        (pushed_there && github_is_reached_by_its_own_name(git, repo, &slug)).then_some(slug)
    })
}

/// Read `owner/name` from an address that leads to GitHub by its own name or by one from the operator's SSH settings.
fn slug_led_to(git: &Git, repo: &Path, url: &str) -> Option<String> {
    slug_from_url(url).or_else(|| slug_by_ssh_name(git, repo, url))
}

/// Tell whether every address rule in git's settings that fits a repository's own GitHub addresses leads to it there.
fn github_is_reached_by_its_own_name(git: &Git, repo: &Path, slug: &str) -> bool {
    let Ok(done) = git.run(&Request::new(Some(repo), CONFIG_MATCHING.with(&["^url\\..*\\.(push)?insteadof$"]))) else { return false };
    let own = [clone_url(slug), ssh_url(slug)];
    let rules = decoded_text(&done.stdout);
    let leads_there = |rule: &str| {
        let Some((base, short)) = rule.strip_prefix("url.").and_then(|rule| rule.split_once(".insteadof ").or_else(|| rule.split_once(".pushinsteadof "))) else { return false };
        own.iter().filter_map(|address| address.strip_prefix(short)).all(|rest| slug_led_to(git, repo, &format!("{base}{rest}")).as_deref() == Some(slug))
    };
    done.code == Some(1) || (done.succeeded() && rules.lines().all(leads_there))
}

/// Name the origin's default branch, `main` when the origin names none.
pub fn default_branch(git: &Git, repo: &Path) -> String {
    let done = git.run(&Request::new(Some(repo), SYMBOLIC_REF_ORIGIN_HEAD.call())).ok().filter(Finished::succeeded);
    let named = done.map(|done| decoded_text(&done.stdout).trim_matches(is_space).to_string()).unwrap_or_default();
    named.strip_prefix("refs/remotes/origin/").filter(|branch| !branch.is_empty()).unwrap_or("main").to_string()
}
