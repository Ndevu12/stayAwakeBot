//! Reads the GitHub accounts a config names in `targets.github` the way main reads them: the users
//! and organizations a remote run lists, and whether forks and archived repositories are kept.

use saw_utils::data_value::Value;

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
}

/// Read `targets.github` from a config's contents, an empty set of accounts for none.
pub(super) fn github_accounts(contents: Option<&Value>) -> GithubAccounts {
    let github = contents.and_then(|contents| contents.get("targets")).and_then(|targets| targets.get("github"));
    let Some(github) = github.filter(Value::is_truthy) else { return GithubAccounts::default() };
    let truthy = |field: &str| github.get(field).is_some_and(|value| value.is_truthy());
    let names = |field: &str| -> Vec<String> {
        let listed = github.get(field).and_then(|named| named.as_list().map(|items| items.iter().collect::<Vec<Value>>()));
        listed.unwrap_or_default().iter().filter_map(|item| item.as_text().map(String::from)).collect()
    };
    GithubAccounts {
        named: truthy("users") || truthy("orgs"),
        users: names("users"),
        orgs: names("orgs"),
        include_forks: truthy("include_forks"),
        include_archived: truthy("include_archived"),
    }
}
