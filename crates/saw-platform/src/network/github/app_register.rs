//! Registers a new GitHub App through GitHub's manifest flow and installs it, on one loopback
//! server that takes GitHub's redirects.

use std::sync::Arc;
use std::time::Duration;

use saw_utils::data_value::Value;
use saw_utils::encodings::url_safe_base64::encode_url_safe_unpadded;

use super::app_callback::{answer, waited, SharedRedirects};
use super::app_file::{save_config, AppRecord};
use super::app_manifest::exchange_manifest_code;
use super::app_settings::install_url;
use super::Fetch;
use crate::env::Environment;
use crate::network::loopback::LoopbackServer;
use crate::random::fill_random;

const STATE_BYTES: usize = 32;

/// How long main waits for GitHub's redirect after the App is created, and after it is installed.
#[derive(Debug, Clone, Copy)]
pub struct TimeLimits {
    pub registration: Duration,
    pub installation: Duration,
}

/// Main's time limits: five minutes to create the App, ten to install it.
pub const MAIN_TIME_LIMITS: TimeLimits = TimeLimits { registration: Duration::from_secs(300), installation: Duration::from_secs(600) };

/// What registering needs: the environment, the fetch, the browser opener, none to open nothing,
/// and the time limits.
pub struct Registering<'a> {
    pub env: &'a Environment,
    pub fetch: Fetch<'a>,
    pub open_browser: Option<&'a dyn Fn(&str) -> bool>,
    pub limits: TimeLimits,
}

/// The App registered: its id and slug as GitHub gave them, its installation when one came back,
/// and where to install it.
#[derive(Debug, Clone)]
pub struct Registered {
    pub id: Value,
    pub slug: Value,
    pub installation_id: Option<String>,
    pub install_url: String,
}

/// Register a new App with GitHub, save its file and wait for it to be installed, or say why not.
pub fn register_via_browser(with: &Registering<'_>, name: &str) -> Result<Registered, String> {
    let state = new_state().map_err(|error| format!("registration failed: {error}"))?;
    let shared = SharedRedirects::default();
    let server = {
        let (shared, state, name) = (Arc::clone(&shared), state.clone(), name.to_string());
        LoopbackServer::start(move |target, port| answer(target, port, &state, &name, &shared))
    }
    .map_err(|error| format!("registration failed: {error}"))?;
    let start_url = format!("http://127.0.0.1:{}/start", server.port());
    if let Some(open) = with.open_browser {
        open(&start_url);
    }
    let code = match waited(&shared, with.limits.registration, |redirects| redirects.registration.clone()) {
        None => return Err(format!("timed out waiting for GitHub redirect (open {start_url} manually and retry)")),
        Some(Err(error)) => return Err(format!("GitHub returned an error: {error}")),
        Some(Ok(code)) => code,
    };
    let payload = exchange_manifest_code(with.fetch, &code)?;
    let field = |key: &str| payload.get(key).unwrap_or(Value::Null);
    let (id, pem, slug) = (field("id"), field("pem"), field("slug"));
    if !pem.is_truthy() || !id.is_truthy() {
        return Err("conversion response missing id/pem".into());
    }
    let shown_name = Some(field("name")).filter(Value::is_truthy).unwrap_or_else(|| Value::plain_text(name));
    let (app_id, pem) = (id.display_text(), pem.as_text().map_or_else(|| pem.display_text(), str::to_string));
    let record = AppRecord { app_id: &app_id, private_key_pem: &pem, installation_id: None, slug: &slug, name: &shown_name };
    save_config(with.env, &record).map_err(|error| format!("registration failed: {error}"))?;
    let slug_text = Some(&slug).filter(|slug| slug.is_truthy()).map(Value::display_text);
    let install = install_url(slug_text.as_deref());
    if let Some(open) = with.open_browser {
        open(&install);
    }
    let installation_id = match waited(&shared, with.limits.installation, |redirects| redirects.installation.clone()) {
        Some(Err(error)) => return Err(format!("install callback error: {error}")),
        Some(Ok(installation_id)) => {
            let installed = AppRecord { installation_id: Some(&installation_id), ..record };
            save_config(with.env, &installed).map_err(|error| format!("registration failed: {error}"))?;
            Some(installation_id)
        }
        None => None,
    };
    drop(server);
    Ok(Registered { id, slug, installation_id, install_url: install })
}

/// Make the run's state value: 32 random bytes in URL-safe base64, as `token_urlsafe(32)` does.
fn new_state() -> std::io::Result<String> {
    let mut bytes = [0u8; STATE_BYTES];
    fill_random(&mut bytes)?;
    Ok(encode_url_safe_unpadded(&bytes))
}
