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

/// What a run lists its repositories from, and what it says of a list that ended early.
pub(crate) const LIST_NAME: &str = "GitHub's list of repositories";
pub(crate) const LIST_UNREAD: &str = "GitHub's list of repositories could not be read to its end. Check the names you gave, your connection and your sign-in, then run this again.";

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

/// The repositories a remote run acts on.
pub(crate) struct Resolved {
    /// Their `owner/name`, sorted, each once.
    pub slugs: Vec<String>,
    /// Whether every listing was read to its end.
    pub complete: bool,
}

/// Resolve the repositories a remote run scans, each listing that fails named on the error stream.
pub(crate) fn resolved_repositories(named: &NamedOnLine<'_>, accounts: &GithubAccounts, sign_in: &SignIn, fetch: Fetch<'_>, err: &mut dyn Write) -> io::Result<Resolved> {
    if let Some(unusable) = accounts.unusable.as_ref().filter(|_| !named.any()) {
        writeln!(err, "{unusable}")?;
        return Ok(Resolved { slugs: Vec::new(), complete: false });
    }
    let token = sign_in.token.as_deref().filter(|token| !token.is_empty());
    let included = Included { forks: accounts.include_forks, archived: accounts.include_archived };
    let (mut resolved, mut complete) = (Vec::new(), true);
    let (users, orgs) = if named.any() { (named.users, named.orgs) } else { (accounts.users.as_slice(), accounts.orgs.as_slice()) };
    resolved.extend(named.slugs.iter().cloned());
    let accounts_named = users.iter().map(|user| Account::User(user)).chain(orgs.iter().map(|org| Account::Organization(org)));
    for account in accounts_named {
        complete &= take(account_repositories(fetch, account, token, included), &mut resolved, err)?;
    }
    if !named.any() && resolved.is_empty() && token.is_some() {
        let own = match sign_in.source {
            Some(TokenSource::GithubApp) => installation_repositories(fetch, token, included.archived),
            _ => own_repositories(fetch, token, included),
        };
        complete &= take(own, &mut resolved, err)?;
    }
    Ok(Resolved { slugs: resolved.into_iter().collect::<BTreeSet<String>>().into_iter().collect(), complete })
}

/// Keep a listing's repositories and name its failure on the error stream, telling whether it was whole.
fn take(listing: Listing, resolved: &mut Vec<String>, err: &mut dyn Write) -> io::Result<bool> {
    if let Some(failure) = &listing.failure {
        writeln!(err, "{}", failure_line(failure))?;
    }
    resolved.extend(listing.slugs);
    Ok(listing.failure.is_none())
}
