//! Reads what the GitHub App set up on this machine is called and whether it is ready.

use std::path::PathBuf;

use saw_utils::data_value::Value;

use super::app_installation::{app_id, load_config, private_key, raw_variable, signed_jwt, AppMinting, INSTALLATION_ID_VARIABLE};
use super::{read, ReadCause};
use crate::env::Environment;
use crate::sandbox::stores::Stores;

/// The App's file, as `saw auth app register` writes it.
pub fn config_path(env: &Environment) -> PathBuf {
    Stores::new(env).github_app()
}

/// Tell whether a GitHub App is set up, by its id and private key in the environment or its file.
pub fn is_configured(env: &Environment) -> bool {
    matches!((app_id(env), private_key(env)), (Ok(Some(_)), Ok(Some(_))))
}

/// Read one text field of the App's file, none when the file or the field is missing or empty.
pub fn config_text(env: &Environment, field: &str) -> Option<String> {
    let config = load_config(env).ok().flatten()?;
    config.get(field).filter(Value::is_truthy).map(|value| value.display_text())
}

/// Name the account an App sign-in acts as: its installation, else the App's slug or id.
pub fn installation_actor_label(env: &Environment) -> String {
    let installation = raw_variable(env, INSTALLATION_ID_VARIABLE).or_else(|| config_text(env, "installation_id"));
    let slug = config_text(env, "slug").or_else(|| config_text(env, "name"));
    match (installation, slug) {
        (Some(id), Some(slug)) => format!("installation:{id} ({slug})"),
        (Some(id), None) => format!("installation:{id}"),
        (None, Some(slug)) => format!("app:{slug}"),
        (None, None) => app_id(env).ok().flatten().map_or_else(|| "github-app".to_string(), |id| format!("app:{id}")),
    }
}

/// Tell whether the App set up here still exists on GitHub: none when that cannot be told.
pub fn app_exists(with: &AppMinting<'_>) -> Option<bool> {
    let (Ok(Some(id)), Ok(Some(key))) = (app_id(with.env), private_key(with.env)) else { return None };
    let app_jwt = signed_jwt(with, &id, &key).ok()?;
    match read(with.fetch, "/app", Some(&app_jwt)) {
        Ok(app) => Some(app.as_map().is_some() && app.get("id").is_some_and(|id| id.is_truthy())),
        Err(failure) if failure.cause == ReadCause::NotFound => Some(false),
        Err(_) => None,
    }
}

/// Name where the App is installed on an account, by its slug.
pub fn install_url(slug: Option<&str>) -> String {
    match slug {
        Some(slug) => format!("https://github.com/apps/{slug}/installations/new"),
        None => "https://github.com/settings/apps".to_string(),
    }
}

/// Name the App's settings page, by its slug or else its id.
pub fn settings_url(slug: Option<&str>, app_id: Option<&str>) -> String {
    match (slug, app_id) {
        (Some(slug), _) => format!("https://github.com/settings/apps/{slug}"),
        (None, Some(id)) => format!("https://github.com/settings/apps/{id}"),
        (None, None) => "https://github.com/settings/apps".to_string(),
    }
}
