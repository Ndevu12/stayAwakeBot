//! Mints the App installation token for the installation that owns one repository: one App
//! installed on several accounts serves each with its own token.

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

/// Mint a token for the installation owning a repository. Gives the token, none when no App is set
/// up, or why the App cannot reach the repository or gave no token.
pub fn repository_installation_token(with: &AppMinting<'_>, repo_slug: &str) -> Result<Option<String>, AppFailure> {
    let (app_id, key) = (app_id(with.env)?, private_key(with.env)?);
    let (Some(app_id), Some(key)) = (app_id, key) else { return Ok(None) };
    let app_jwt = signed_jwt(with, &app_id, &key)?;
    let found = read(with.fetch, &format!("/repos/{repo_slug}/installation"), Some(&app_jwt)).ok();
    let id = found.as_ref().filter(|found| found.as_map().is_some()).and_then(|found| found.get("id")).filter(Value::is_truthy);
    let Some(id) = id else {
        let owner = repo_slug.split('/').next().unwrap_or_default();
        return Err(AppFailure::Unavailable(format!("the StayAwakeBot App cannot reach {repo_slug}: {}.", install_guidance(with, owner)?)));
    };
    let path = format!("/app/installations/{}/access_tokens", id.display_text());
    let answer = send(with.fetch, "POST", &path, Some(&app_jwt));
    if let Err(failure) = &answer {
        eprintln!("{}", super::failure_line(failure));
    }
    let answer = answer.ok().filter(|answer| answer.as_map().is_some());
    let Some(token) = answer.as_ref().and_then(|answer| answer.get("token")).filter(Value::is_truthy) else {
        return Err(AppFailure::Unavailable("could not mint an installation token (check the App ID, private key, and installation).".into()));
    };
    let token = token.display_text();
    minted_permissions::record(&token, answer.as_ref().and_then(|answer| answer.get("permissions")).as_ref());
    Ok(Some(token))
}
