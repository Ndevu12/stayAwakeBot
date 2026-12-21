//! The SSH signing keys GitHub holds for the account a token belongs to.

use super::{Fetch, quoted_path, read};

/// List the SSH signing keys GitHub holds for an account, None when GitHub cannot be asked.
pub fn list_ssh_signing_keys(fetch: Fetch<'_>, login: &str, token: Option<&str>) -> Option<Vec<String>> {
    let path = format!("/users/{}/ssh_signing_keys?per_page=100", quoted_path(login).replace('/', "%2F"));
    let listed = read(fetch, &path, token).ok()?;
    let entries = listed.as_list()?;
    Some(entries.iter().filter(|entry| entry.as_map().is_some()).filter_map(|entry| entry.get("key")?.as_text().map(str::to_string)).collect())
}

/// List the SSH signing keys of the account the token belongs to, none when the account or its keys cannot be read.
pub fn signing_keys_on_github(fetch: Fetch<'_>, token: Option<&str>) -> Vec<String> {
    let Some(token) = token.filter(|token| !token.is_empty()) else { return Vec::new() };
    let account = read(fetch, "/user", Some(token)).ok().filter(|account| account.as_map().is_some());
    let login = account.and_then(|account| account.get("login")).and_then(|login| login.as_text().filter(|login| !login.is_empty()).map(str::to_string));
    login.and_then(|login| list_ssh_signing_keys(fetch, &login, Some(token))).unwrap_or_default()
}
