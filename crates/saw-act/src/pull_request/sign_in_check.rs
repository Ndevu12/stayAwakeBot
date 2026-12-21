//! Checks the GitHub sign-in before any push: that GitHub accepts it, and that what it may do covers
//! pushing to a repository and opening pull requests.

use std::collections::BTreeSet;

use saw_platform::env::Environment;
use saw_platform::network::Fetch;
use saw_platform::network::github::minted_permissions::permissions_for;
use saw_platform::network::github::pulls::{authenticated_user, repository};
use saw_platform::network::github::sign_in::no_credential_hint;
use saw_platform::network::github::{api_request, read};
use saw_utils::data_value::Value;

/// What a sign-in may do, named and ordered as main orders them.
const CONTENTS_WRITE: &str = "contents_write";
const PULL_REQUESTS_WRITE: &str = "pull_requests_write";

/// What opening fix pull requests needs, each with the words that say what it allows.
const NEEDED: [(&str, &str); 2] = [(CONTENTS_WRITE, "push to the repository"), (PULL_REQUESTS_WRITE, "open pull requests")];

/// The line naming every need, for a sign-in GitHub did not accept or none at all.
const NEEDS_EVERYTHING: &str = "Sign in with an account that can push to the repository and open pull requests.";

/// What each classic scope lets a token do.
fn scope_grants(scope: &str) -> &'static [&'static str] {
    match scope {
        "repo" | "public_repo" => &[CONTENTS_WRITE, PULL_REQUESTS_WRITE],
        _ => &[],
    }
}

/// What an installation's permissions let its token do.
fn permission_grants(permissions: &[(String, String)]) -> BTreeSet<&'static str> {
    let written = |name: &str| permissions.iter().any(|(key, level)| key.to_lowercase() == name && level.to_lowercase() == "write");
    [("contents", CONTENTS_WRITE), ("pull_requests", PULL_REQUESTS_WRITE)].into_iter().filter(|(name, _)| written(name)).map(|(_, grant)| grant).collect()
}

/// Tell whether a call answered with a JSON object.
fn object(answer: Result<Value, saw_platform::network::github::ReadFailure>) -> Option<Value> {
    answer.ok().filter(|value| value.as_map().is_some())
}

/// Tell whether GitHub accepts the token: for a user, on the run's repository, or at all.
fn accepted(fetch: Fetch<'_>, token: &str, repo_slug: Option<&str>) -> bool {
    if object(authenticated_user(fetch, Some(token))).is_some() {
        return true;
    }
    if let Some((owner, name)) = repo_slug.and_then(|slug| slug.split_once('/')) {
        return object(repository(fetch, owner, name, Some(token))).is_some();
    }
    read(fetch, "/rate_limit", Some(token)).is_ok_and(|value| !matches!(value, Value::Null))
}

/// Read a classic token's scopes from GitHub's answer, none when it names none.
fn oauth_scopes(fetch: Fetch<'_>, token: &str) -> Option<Vec<String>> {
    let answer = fetch(&api_request("/rate_limit", Some(token))).ok().filter(|answer| (200..300).contains(&answer.status))?;
    let named = answer.header("x-oauth-scopes")?;
    Some(named.split(',').map(str::trim).filter(|scope| !scope.is_empty()).map(str::to_string).collect())
}

/// Say why fix pull requests cannot be opened with this sign-in, or nothing when it may open them.
pub fn open_fix_pull_requests_refusal(fetch: Fetch<'_>, token: Option<&str>, environment: &Environment) -> Option<String> {
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return Some(format!("{}\n{NEEDS_EVERYTHING}", no_credential_hint("opening fix pull requests", environment)));
    };
    let live = accepted(fetch, token, environment.github_repository().as_deref());
    let scopes = oauth_scopes(fetch, token);
    let mut granted: Option<BTreeSet<&str>> = scopes.map(|scopes| scopes.iter().flat_map(|scope| scope_grants(&scope.to_lowercase()).iter().copied()).collect());
    if let Some(permissions) = permissions_for(token) {
        granted = Some(permission_grants(&permissions));
    }
    let login = object(authenticated_user(fetch, Some(token))).and_then(|user| user.get("login")).filter(Value::is_truthy).map(|login| login.display_text());
    if !live {
        return Some(format!(
            "GitHub could not be reached, or it did not accept your sign-in — nothing started. Check your connection, then sign in again.\n{NEEDS_EVERYTHING}\n  → sign in again: `gh auth login   # or saw auth app register`"
        ));
    }
    let missing: Vec<&str> = NEEDED.iter().filter(|(need, _)| granted.as_ref().is_some_and(|granted| !granted.contains(need))).map(|(_, words)| *words).collect();
    if missing.is_empty() {
        return None;
    }
    let who = login.unwrap_or_else(|| "preflight".into());
    Some(format!(
        "{who} cannot be used for opening fix pull requests.\nSign in with an account that can {}.\n  → sign in with an account that can push and open pull requests\n  → or give saw its own sign-in with that access: `saw auth app register`",
        missing.join(" and ")
    ))
}
