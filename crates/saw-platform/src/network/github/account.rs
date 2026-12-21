//! Asks GitHub about a sign-in: the account it belongs to, whether GitHub accepts it, and its
//! classic scopes.

use std::collections::BTreeSet;

use saw_utils::data_value::Value;

use super::{api_request, read, Fetch};

/// Read the login of the account a sign-in belongs to.
pub fn account_login(fetch: Fetch<'_>, token: &str) -> Option<Option<String>> {
    let user = read(fetch, "/user", Some(token)).ok().filter(|user| user.as_map().is_some())?;
    Some(user.get("login").filter(Value::is_truthy).map(|login| login.display_text()))
}

/// Tell whether GitHub accepts a sign-in with no repository in view, after its account read.
pub fn accepted_without_account(fetch: Fetch<'_>, token: &str) -> bool {
    read(fetch, "/rate_limit", Some(token)).is_ok_and(|limits| !matches!(limits, Value::Null))
}

/// Read the classic scopes GitHub names for a sign-in.
pub fn classic_scopes(fetch: Fetch<'_>, token: &str) -> Option<BTreeSet<String>> {
    let answer = fetch(&api_request("/rate_limit", Some(token))).ok()?;
    if !(200..300).contains(&answer.status) {
        return None;
    }
    let named = answer.header("X-OAuth-Scopes")?;
    Some(named.split(',').map(str::trim).filter(|scope| !scope.is_empty()).map(String::from).collect())
}
