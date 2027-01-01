//! Reads GitHub for a collection: an account's repositories, private ones too for the signed-in user,
//! and each repository's activity list through saw's API client, and the copies through saw's cloner.

use std::path::Path;

use saw_git::branch_deletion::BranchTip;
use saw_git::remote::{GitRunner, GithubCloner};
use saw_platform::network::github::activity::repository_activity;
use saw_platform::network::github::account::account_login;
use saw_platform::network::github::repositories::{Account, Included, account_repositories, own_repositories};
use saw_platform::network::github::{Fetch, failure_line};
use saw_utils::data_value::Value;

use super::{ActivitySource, RepositoryCopier};

/// GitHub's API, read with one fetch and one token.
pub struct GithubActivity<'a> {
    pub fetch: Fetch<'a>,
    pub token: Option<&'a str>,
}

impl GithubActivity<'_> {
    /// Tell whether saw is signed in to GitHub as this user.
    fn signed_in_as(&self, user: &str) -> Result<bool, String> {
        let Some(token) = self.token else { return Ok(false) };
        let login = account_login(self.fetch, token).ok_or("GitHub did not say which account saw is signed in to")?;
        Ok(login.is_some_and(|login| login.eq_ignore_ascii_case(user)))
    }
}

impl ActivitySource for GithubActivity<'_> {
    fn repositories(&self, account: Account<'_>) -> Result<Vec<String>, String> {
        let included = Included { forks: true, archived: true };
        let (listing, owner) = match account {
            Account::User(name) if self.signed_in_as(name)? => (own_repositories(self.fetch, self.token, included), Some(name)),
            Account::User(name) => (account_repositories(self.fetch, account, self.token, included), Some(name)),
            Account::Organization(_) => (account_repositories(self.fetch, account, self.token, included), None),
        };
        if let Some(failure) = listing.failure {
            return Err(failure_line(&failure));
        }
        let owned = |slug: &String| owner.is_none_or(|owner| slug.split_once('/').is_some_and(|(of, _)| of.eq_ignore_ascii_case(owner)));
        Ok(listing.slugs.into_iter().filter(owned).collect())
    }

    fn activity(&self, slug: &str) -> Result<Vec<Value>, String> {
        repository_activity(self.fetch, slug, self.token).map_err(|failure| failure_line(&failure))
    }
}

impl RepositoryCopier for GithubCloner<'_> {
    fn mirror(&self, slug: &str, destination: &Path) -> bool {
        self.mirror_into(slug, destination)
    }

    fn branches(&self, slug: &str) -> Option<Vec<BranchTip>> {
        self.branch_tips(slug, "")
    }

    fn fetch_commits(&self, slug: &str, mirror: &Path, commits: &[String]) {
        self.fetch_commits_into(slug, mirror, commits);
    }

    fn runner(&self) -> &dyn GitRunner {
        GithubCloner::runner(self)
    }
}
