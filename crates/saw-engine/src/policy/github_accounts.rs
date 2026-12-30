//! Reads the GitHub accounts a config names in `targets.github` the way main reads them: the users
//! and organizations a remote run lists, and whether forks and archived repositories are kept.

use std::path::PathBuf;

use saw_utils::data_value::Value;

use super::unusable;

/// The GitHub accounts a config names, and what their listings keep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GithubAccounts {
    /// Whether `users` or `orgs` holds anything at all.
    pub named: bool,
    /// The users named as text, in order.
    pub users: Vec<String>,
    /// The organizations named as text, in order.
    pub orgs: Vec<String>,
    pub include_forks: bool,
    pub include_archived: bool,
    /// The error naming the setting of a shape no listing can use, None when every setting can be used.
    pub unusable: Option<String>,
}

/// Read `targets.github` from a config's contents, an empty set of accounts for none.
pub(super) fn github_accounts(contents: Option<&Value>, config: &Option<PathBuf>) -> GithubAccounts {
    let cannot_use = |setting: &str| GithubAccounts { unusable: Some(unusable(config, setting)), ..GithubAccounts::default() };
    let targets = contents.and_then(|contents| contents.get("targets")).filter(Value::is_truthy);
    if targets.as_ref().is_some_and(|targets| targets.as_map().is_none()) {
        return cannot_use("targets");
    }
    let Some(github) = targets.and_then(|targets| targets.get("github")).filter(Value::is_truthy) else { return GithubAccounts::default() };
    if github.as_map().is_none() {
        return cannot_use("targets.github");
    }
    let truthy = |field: &str| github.get(field).is_some_and(|value| value.is_truthy());
    let (include_forks, include_archived) = (truthy("include_forks"), truthy("include_archived"));
    let names = |field: &str| -> Option<Vec<String>> {
        let Some(named) = github.get(field).filter(Value::is_truthy) else { return Some(Vec::new()) };
        named.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect()
    };
    let (Some(users), Some(orgs)) = (names("users"), names("orgs")) else {
        let setting = if names("users").is_none() { "targets.github.users" } else { "targets.github.orgs" };
        return GithubAccounts { include_forks, include_archived, ..cannot_use(setting) };
    };
    GithubAccounts { named: truthy("users") || truthy("orgs"), users, orgs, include_forks, include_archived, unusable: None }
}
