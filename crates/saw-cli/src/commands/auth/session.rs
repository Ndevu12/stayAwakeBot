//! Finds the GitHub sign-in saw uses and asks GitHub what it may do, and reads the App set up here,
//! for `saw auth` and `saw doctor`.

use saw_model::identity::capabilities::from_classic_scopes;
use saw_model::identity::gate::{require, Decision};
use saw_model::identity::intents::Intent;
use saw_model::identity::session::Session;
use saw_platform::env::Environment;
use saw_platform::network::github::account::{account_login, accepted_without_account, classic_scopes};
use saw_platform::network::github::app_installation::{load_config, INSTALLATION_ID_VARIABLE};
use saw_platform::network::github::app_settings::{config_path, installation_actor_label, is_configured};
use saw_platform::network::github::sign_in::{no_credential_hint, SignIn, TokenSource};
use saw_platform::network::Fetch;
use saw_present::auth_output::{AppFile, AppView};
use saw_utils::data_value::Value;

/// Ask GitHub whether a sign-in is live, whose it is and its classic scopes.
pub fn resolve_session(sign_in: &SignIn, fetch: Fetch<'_>, environment: &Environment) -> Session {
    let (Some(token), Some(source)) = (sign_in.token.as_deref(), sign_in.source) else { return Session::signed_out() };
    let account = account_login(fetch, token);
    let live = account.is_some() || accepted_without_account(fetch, token);
    let mut session = Session { signed_in: true, source: Some(source.as_str().to_string()), kind: "user", live, ..Session::signed_out() };
    session.detail = if live { String::new() } else { "token rejected or API unreachable".to_string() };
    match source {
        TokenSource::GithubApp | TokenSource::Variable("GITHUB_TOKEN") => {
            session.kind = if source == TokenSource::GithubApp { "app_installation" } else { "actions" };
            session.actor = Some(installation_actor_label(environment));
        }
        _ => {
            session.actor = account.flatten();
            session.scopes = classic_scopes(fetch, token);
            session.capabilities = session.scopes.as_ref().map(from_classic_scopes);
        }
    }
    session
}

/// Decide each action's gate for a session.
pub fn decisions(session: &Session, intents: &[Intent], environment: &Environment) -> Vec<Decision> {
    intents.iter().map(|intent| require(*intent, session, &no_credential_hint(intent.what_it_does(), environment))).collect()
}

/// Read the GitHub App set up on this machine.
pub fn app_view(environment: &Environment) -> AppView {
    let file = load_config(environment).ok().flatten().map(|config| {
        let field = |name: &str| config.get(name).filter(Value::is_truthy).map(|value| value.display_text());
        AppFile { app_id: field("app_id"), name: field("name"), slug: field("slug"), installation_id: field("installation_id") }
    });
    AppView {
        configured: is_configured(environment),
        file,
        config_path: config_path(environment).display().to_string(),
        installation_in_environment: environment.os_value(INSTALLATION_ID_VARIABLE).is_some_and(|id| !id.is_empty()),
    }
}
