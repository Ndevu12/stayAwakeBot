//! Resolves the GitHub repositories a remote scan or guard run acts on, in main's order: the repositories, users and
//! organizations the line names, then the accounts the config names, then the signed-in account's own.

use std::collections::BTreeSet;
use std::io::{self, Write};

use saw_engine::policy::GithubAccounts;
use saw_platform::network::Fetch;
use saw_platform::network::github::failure_line;
use saw_platform::network::github::repositories::{Account, Included, Listing, account_repositories, installation_repositories, own_repositories};
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The repositories, users and organizations a command line names.
pub struct NamedOnLine<'a> {
    pub slugs: &'a [String],
    pub users: &'a [String],
    pub orgs: &'a [String],
}

impl NamedOnLine<'_> {
    /// Tell whether the line names any repository or account.
    fn any(&self) -> bool {
        !(self.slugs.is_empty() && self.users.is_empty() && self.orgs.is_empty())
    }
}

/// Word which repositories a remote run resolved, for the line that starts its scan.
pub(crate) fn remote_scope(named: &NamedOnLine<'_>, accounts: &GithubAccounts) -> String {
    if !named.any() {
        let scope = if accounts.named { "configured targets" } else { "your own repos" };
        return scope.to_string();
    }
    let mut parts = Vec::new();
    if !named.users.is_empty() {
        parts.push(format!("user {}", named.users.join(", ")));
    }
    if !named.orgs.is_empty() {
        parts.push(format!("org {}", named.orgs.join(", ")));
    }
    if !named.slugs.is_empty() {
        parts.push(format!("{} named repo(s)", named.slugs.len()));
    }
    parts.join("; ")
}

/// Read words as repository names, a byte that is not UTF-8 written U+FFFD, which no slug may hold.
pub(crate) fn slugs_of<'w>(words: impl IntoIterator<Item = &'w SurrogateText>) -> Vec<String> {
    words.into_iter().map(SurrogateText::with_surrogates_replaced).collect()
}

/// Resolve the repositories a remote run scans, each listing that fails named on the error stream.
/// Gives their `owner/name` sorted, each once.
pub(crate) fn resolved_repositories(named: &NamedOnLine<'_>, accounts: &GithubAccounts, sign_in: &SignIn, fetch: Fetch<'_>, err: &mut dyn Write) -> io::Result<Vec<String>> {
    let token = sign_in.token.as_deref().filter(|token| !token.is_empty());
    let included = Included { forks: accounts.include_forks, archived: accounts.include_archived };
    let mut resolved: Vec<String> = Vec::new();
    let (users, orgs) = if named.any() { (named.users, named.orgs) } else { (accounts.users.as_slice(), accounts.orgs.as_slice()) };
    resolved.extend(named.slugs.iter().cloned());
    let accounts_named = users.iter().map(|user| Account::User(user)).chain(orgs.iter().map(|org| Account::Organization(org)));
    for account in accounts_named {
        take(account_repositories(fetch, account, token, included), &mut resolved, err)?;
    }
    if !named.any() && resolved.is_empty() && token.is_some() {
        let own = match sign_in.source {
            Some(TokenSource::GithubApp) => installation_repositories(fetch, token, included.archived),
            _ => own_repositories(fetch, token, included),
        };
        take(own, &mut resolved, err)?;
    }
    Ok(resolved.into_iter().collect::<BTreeSet<String>>().into_iter().collect())
}

/// Keep a listing's repositories and name its failure on the error stream.
fn take(listing: Listing, resolved: &mut Vec<String>, err: &mut dyn Write) -> io::Result<()> {
    if let Some(failure) = &listing.failure {
        writeln!(err, "{}", failure_line(failure))?;
    }
    resolved.extend(listing.slugs);
    Ok(())
}
