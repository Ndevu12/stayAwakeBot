//! Names the GitHub repository a checkout's `origin` remote points at.

use std::path::Path;

use saw_platform::network::github::slug::is_repository_slug;
use saw_platform::programs::Finished;
use saw_utils::characters::is_space;
use saw_utils::program_text::decoded_text;

use crate::calls::REMOTE_ORIGIN_URL;
use crate::remote::transport_of;
use crate::{Git, Request};

/// GitHub's host. Its subdomains are GitHub's too.
const GITHUB: &str = "github.com";

/// Read `owner/name` from a GitHub SSH or HTTPS address, none for an address elsewhere or a folder.
pub fn slug_from_url(url: &str) -> Option<String> {
    let (host, path) = host_and_path(url.trim_matches(is_space))?;
    let path = path.strip_suffix('/').unwrap_or(path);
    let slug = path.strip_suffix(".git").filter(|named| !named.ends_with('/')).unwrap_or(path);
    (is_github(host) && is_repository_slug(slug)).then(|| slug.to_string())
}

/// Split the address of a repository on another machine into the host git would reach and the path there.
fn host_and_path(url: &str) -> Option<(&str, &str)> {
    if transport_of(url)? == "file" {
        return None;
    }
    let (authority, path) = match url.split_once("://") {
        Some((_, rest)) => rest.split_once('/')?,
        None => url.split_once(':')?,
    };
    let host = authority.rsplit('@').next().unwrap_or(authority);
    Some((host.split_once(':').map_or(host, |(name, _port)| name), path))
}

/// Tell whether a host is GitHub's.
fn is_github(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let is_name = host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    is_name && host.strip_suffix(GITHUB).is_some_and(|before| before.is_empty() || before.ends_with('.'))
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
