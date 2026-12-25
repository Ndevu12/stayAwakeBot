//! Lists GitHub repositories page by page: an account's, the signed-in user's own, or a GitHub App
//! installation's.

use saw_utils::data_value::Value;

use super::{Fetch, ReadCause, ReadFailure, read};

/// The repositories GitHub gives in one full page.
const PAGE_SIZE: usize = 100;

/// Whether a listing keeps forks and archived repositories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Included {
    pub forks: bool,
    pub archived: bool,
}

/// A GitHub account whose repositories are listed: a user or an organization, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account<'a> {
    User(&'a str),
    Organization(&'a str),
}

/// What a listing gave: each kept repository's `owner/name` in GitHub's order, and the failed read
/// that ended it early.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub slugs: Vec<String>,
    pub failure: Option<ReadFailure>,
}

/// List an account's repositories, forks and archived ones kept as asked.
pub fn account_repositories(fetch: Fetch<'_>, account: Account<'_>, token: Option<&str>, included: Included) -> Listing {
    let (base, name) = match account {
        Account::User(name) => ("users", name),
        Account::Organization(name) => ("orgs", name),
    };
    paged(fetch, token, included, |page| format!("/{base}/{name}/repos?per_page=100&page={page}&type=all"), listed)
}

/// List the repositories the signed-in user owns, private ones included, forks and archived ones
/// kept as asked.
pub fn own_repositories(fetch: Fetch<'_>, token: Option<&str>, included: Included) -> Listing {
    paged(fetch, token, included, |page| format!("/user/repos?per_page=100&page={page}&affiliation=owner"), listed)
}

/// List the repositories a GitHub App installation reaches, forks kept and archived ones as asked.
pub fn installation_repositories(fetch: Fetch<'_>, token: Option<&str>, include_archived: bool) -> Listing {
    let included = Included { forks: true, archived: include_archived };
    let repositories = |answer: &Value| answer.get("repositories").as_ref().and_then(listed);
    paged(fetch, token, included, |page| format!("/installation/repositories?per_page=100&page={page}"), repositories)
}

/// Read each page from the first until one fails, holds no list or is short of a full page.
fn paged(fetch: Fetch<'_>, token: Option<&str>, included: Included, path: impl Fn(u64) -> String, items: impl Fn(&Value) -> Option<Vec<Value>>) -> Listing {
    let mut listing = Listing::default();
    for page in 1_u64.. {
        let no_list = || ReadFailure::new(ReadCause::HttpError, "GitHub did not return a list of repositories");
        match read(fetch, &path(page), token).and_then(|answer| items(&answer).ok_or_else(no_list)) {
            Ok(repositories) if take_page(&mut listing, &repositories, included) => {}
            Ok(_) => break,
            Err(failure) => {
                listing.failure = Some(failure);
                break;
            }
        }
    }
    listing
}

/// Read the items of an answer that is a list.
fn listed(answer: &Value) -> Option<Vec<Value>> {
    answer.as_list().map(|items| items.iter().collect())
}

/// Keep a page's repositories in a listing. Gives whether a next page is read: the page held a full
/// page of repositories.
fn take_page(listing: &mut Listing, repositories: &[Value], included: Included) -> bool {
    listing.slugs.extend(repositories.iter().filter(|repository| kept(repository, included)).filter_map(full_name));
    repositories.len() >= PAGE_SIZE
}

/// Tell whether a listing keeps a repository: a fork or an archived one is kept when asked.
fn kept(repository: &Value, included: Included) -> bool {
    let marked = |field: &str| repository.get(field).is_some_and(|value| value.is_truthy());
    repository.as_map().is_some() && (included.forks || !marked("fork")) && (included.archived || !marked("archived"))
}

/// Read a repository's `owner/name`, none when GitHub gave no name as text.
fn full_name(repository: &Value) -> Option<String> {
    repository.get("full_name").and_then(|name| name.as_text().filter(|name| !name.is_empty()).map(String::from))
}
