//! Mints the App installation token for the installation that owns one repository: one App
//! installed on several accounts serves each with its own token.

use std::collections::BTreeMap;
use std::sync::Mutex;

use saw_utils::data_value::Value;

use super::app_installation::{AppFailure, AppMinting, app_id, config_value, private_key, signed_jwt};
use super::{minted_permissions, read, send};

/// Say where to install the App, or widen its repositories, for an account's repositories to be reached.
fn install_guidance(with: &AppMinting<'_>, owner: &str) -> Result<String, AppFailure> {
    let slug = config_value(with.env, "slug")?.filter(Value::is_truthy).map(|slug| slug.display_text());
    Ok(match slug {
        Some(slug) => format!(
            "install the StayAwakeBot App on '{owner}' (https://github.com/apps/{slug}/installations/new), or if it is installed with 'Only select repositories', add the repo under its Repository access"
        ),
        None => format!("install the StayAwakeBot App on '{owner}' (https://github.com/settings/installations), or add the repo to its selected repositories"),
    })
}

/// Seconds a minted token is trusted for when GitHub names no expiry, and the margin kept before it.
const ASSUMED_LIFETIME_SECONDS: i64 = 3000;
const EXPIRY_MARGIN_SECONDS: i64 = 60;

/// What one run learned about App installations: each account's installation with its repository
/// selection, and each installation's token with the second it expires.
#[derive(Default)]
pub struct RepositoryInstallations {
    owners: Mutex<BTreeMap<String, (String, String)>>,
    tokens: Mutex<BTreeMap<(String, String), (String, i64)>>,
}

/// Read GitHub's `YYYY-MM-DDTHH:MM:SSZ` in seconds after 1970, none for any other form.
fn utc_seconds(text: &str) -> Option<i64> {
    let digits = |range: std::ops::Range<usize>| text.get(range).filter(|part| part.bytes().all(|byte| byte.is_ascii_digit())).and_then(|part| part.parse::<i64>().ok());
    if text.len() != 20 || !text.ends_with('Z') || &text[4..5] != "-" || &text[10..11] != "T" {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let shifted = if month <= 2 { year - 1 } else { year };
    let era_day = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let era_year = shifted.rem_euclid(400);
    let days = shifted.div_euclid(400) * 146_097 + era_year * 365 + era_year / 4 - era_year / 100 + era_day - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

impl RepositoryInstallations {
    /// Mint, or reuse, the token of the installation owning a repository, an installation on all of an
    /// account's repositories looked up once. Gives the token, none with no App, or why there is none.
    pub fn token_for(&self, with: &AppMinting<'_>, repo_slug: &str) -> Result<Option<String>, AppFailure> {
        let (app_id, key) = (app_id(with.env)?, private_key(with.env)?);
        let (Some(app_id), Some(key)) = (app_id, key) else { return Ok(None) };
        let owner = repo_slug.split('/').next().unwrap_or_default().to_string();
        let known = self.owners.lock().expect("the installations are never poisoned").get(&owner).cloned();
        let mut app_jwt = None;
        let installation = match known.filter(|(_, selection)| selection == "all") {
            Some((id, _)) => id,
            None => {
                let jwt = signed_jwt(with, &app_id, &key)?;
                let found = read(with.fetch, &format!("/repos/{repo_slug}/installation"), Some(&jwt)).ok().filter(|found| found.as_map().is_some());
                let Some(id) = found.as_ref().and_then(|found| found.get("id")).filter(Value::is_truthy) else {
                    return Err(AppFailure::Unavailable(format!("the StayAwakeBot App cannot reach {repo_slug}: {}.", install_guidance(with, &owner)?)));
                };
                let selection = found.as_ref().and_then(|found| found.get("repository_selection")).filter(Value::is_truthy).map_or_else(|| "selected".to_string(), |chosen| chosen.display_text());
                self.owners.lock().expect("the installations are never poisoned").insert(owner, (id.display_text(), selection));
                app_jwt = Some(jwt);
                id.display_text()
            }
        };
        let cache_key = (app_id.clone(), installation.clone());
        if let Some((token, expires)) = self.tokens.lock().expect("the tokens are never poisoned").get(&cache_key)
            && expires - EXPIRY_MARGIN_SECONDS > with.now_seconds
        {
            return Ok(Some(token.clone()));
        }
        let app_jwt = match app_jwt {
            Some(jwt) => jwt,
            None => signed_jwt(with, &app_id, &key)?,
        };
        let answer = send(with.fetch, "POST", &format!("/app/installations/{installation}/access_tokens"), Some(&app_jwt));
        if let Err(failure) = &answer {
            eprintln!("{}", super::failure_line(failure));
        }
        let answer = answer.ok().filter(|answer| answer.as_map().is_some());
        let Some(token) = answer.as_ref().and_then(|answer| answer.get("token")).filter(Value::is_truthy) else {
            return Err(AppFailure::Unavailable("could not mint an installation token (check the App ID, private key, and installation).".into()));
        };
        let token = token.display_text();
        let expires_at = answer.as_ref().and_then(|answer| answer.get("expires_at")).and_then(|at| at.as_text().and_then(utc_seconds));
        let expires = expires_at.unwrap_or(with.now_seconds + ASSUMED_LIFETIME_SECONDS);
        self.tokens.lock().expect("the tokens are never poisoned").insert(cache_key, (token.clone(), expires));
        minted_permissions::record(&token, answer.as_ref().and_then(|answer| answer.get("permissions")).as_ref());
        Ok(Some(token))
    }
}
