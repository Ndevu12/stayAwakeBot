//! Finds the GitHub sign-in saw uses, in main's order: a token in the environment, then a GitHub
//! App installation token, then the GitHub CLI's own sign-in.

use std::path::PathBuf;
use std::time::Duration;

use saw_utils::characters::is_space;

use super::app_installation::{installation_token, AppFailure, AppMinting};
use crate::env::{Environment, GH_SECURITY_TOKEN, GITHUB_TOKEN};
use crate::own_search_path::for_lookups;
use crate::programs::on_path::program_on_path;
use crate::programs::Asker;

/// The variables that hold a token, the first one set winning.
pub const TOKEN_VARIABLES: [&str; 2] = [GH_SECURITY_TOKEN, GITHUB_TOKEN];
/// The host the GitHub CLI is asked for a token for.
pub const GITHUB_HOST: &str = "github.com";
/// How long the GitHub CLI has to answer.
pub const GH_TIME_LIMIT: Duration = Duration::from_secs(10);

/// Where a token came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    Variable(&'static str),
    GithubApp,
    Gh,
}

impl TokenSource {
    /// Name the source as main names it. Returns the name.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenSource::Variable(name) => name,
            TokenSource::GithubApp => "github-app",
            TokenSource::Gh => "gh",
        }
    }
}

/// The sign-in found, and the lines main writes to standard error while looking for it.
#[derive(Clone, PartialEq, Eq)]
pub struct SignIn {
    pub token: Option<String>,
    pub source: Option<TokenSource>,
    pub reported: Vec<String>,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = self.token.as_ref().map(|_| "<hidden>");
        out.debug_struct("SignIn").field("token", &token).field("source", &self.source).field("reported", &self.reported).finish()
    }
}

/// Find the GitHub CLI on PATH. Takes the environment. Returns its path, or none.
pub fn gh_path(env: &Environment) -> Option<PathBuf> {
    program_on_path("gh", &for_lookups(env))
}

/// Tell whether the GitHub CLI is on PATH. Takes the environment. Returns the answer.
pub fn gh_installed(env: &Environment) -> bool {
    gh_path(env).is_some()
}

/// Ask the GitHub CLI for its token, for the host and then, for a CLI too old to take a host, with
/// no host. Takes the environment, the asker and the host. Returns the token, or none when the CLI
/// is missing, cannot start, takes too long or gives none.
pub fn gh_token(env: &Environment, asker: &dyn Asker, hostname: &str) -> Option<String> {
    let gh = gh_path(env)?.to_string_lossy().into_owned();
    let with_host = [gh.as_str(), "auth", "token", "--hostname", hostname];
    for argv in [&with_host[..], &with_host[..3]] {
        let argv: Vec<String> = argv.iter().map(|word| word.to_string()).collect();
        let done = asker.ask(&argv)?;
        if !done.succeeded() {
            continue;
        }
        let Ok(printed) = std::str::from_utf8(&done.stdout) else { continue };
        let token = printed.trim_matches(is_space);
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }
    None
}

/// Find the GitHub sign-in: a token variable, then the App's installation token, then the GitHub
/// CLI's. Takes the environment, the asker that runs the GitHub CLI, what minting an App token
/// needs, and the host. Returns the token and its source, none of either for no sign-in, and the
/// lines main reports while looking.
pub fn resolve_token(env: &Environment, asker: &dyn Asker, app: &AppMinting<'_>, hostname: &str) -> SignIn {
    if let Some((token, name)) = TOKEN_VARIABLES.iter().find_map(|name| Some((env.get(name)?, *name))) {
        return SignIn { token: Some(token), source: Some(TokenSource::Variable(name)), reported: Vec::new() };
    }
    let mut reported = Vec::new();
    match installation_token(app, &mut reported) {
        Ok(Some(token)) if !token.is_empty() => {
            return SignIn { token: Some(token), source: Some(TokenSource::GithubApp), reported };
        }
        Ok(_) => {}
        Err(AppFailure::Unavailable(why)) => reported.push(format!("GitHub App auth configured but unavailable: {why}")),
        Err(AppFailure::Unexpected(why)) => reported.push(format!("GitHub App auth error (ignored, falling back): {why}")),
    }
    match gh_token(env, asker, hostname) {
        Some(token) => SignIn { token: Some(token), source: Some(TokenSource::Gh), reported },
        None => SignIn { token: None, source: None, reported },
    }
}

/// Say how to sign in to GitHub for saw to do an action. Takes the action and the environment.
/// Returns the line, naming the GitHub CLI's install page for a machine without it.
pub fn no_credential_hint(action: &str, env: &Environment) -> String {
    let mut letters = action.chars();
    let doing: String = letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default();
    if !gh_installed(env) {
        return format!(
            "{doing} needs you signed in to GitHub: run `saw auth app register`, or install the GitHub CLI (https://cli.github.com) and run `gh auth login`."
        );
    }
    format!("{doing} needs you signed in to GitHub: run `saw auth app register` or `gh auth login`.")
}
