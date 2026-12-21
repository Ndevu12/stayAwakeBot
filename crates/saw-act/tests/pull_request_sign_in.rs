//! Tests for checking the GitHub sign-in before a push, against a GitHub stand-in on the loopback,
//! and for picking the token each repository is acted on with.

use saw_act::pull_request::{open_fix_pull_requests_refusal, token_for_repository};
use saw_platform::network::loopback_github::{LoopbackGithub, ScriptedAnswer};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const TOKEN: &str = "fake-token-for-tests";

fn scopes(named: &str) -> Vec<(String, String)> {
    vec![("X-OAuth-Scopes".to_string(), named.to_string())]
}

fn refusal(answers: Vec<ScriptedAnswer>) -> (Option<String>, Vec<String>) {
    let sandbox = Isolated::new("pull-request-sign-in").unwrap();
    let stand_in = LoopbackGithub::start_with_headers(answers).unwrap();
    let fetch = |request: &Request| -> Result<Response, NetworkError> { stand_in.fetch(request) };
    let said = open_fix_pull_requests_refusal(&fetch, Some(TOKEN), sandbox.sandbox().env());
    (said, stand_in.received().iter().map(|request| format!("{} {}", request.method, request.path)).collect())
}

#[test]
fn a_live_token_with_the_repo_scope_may_open_fix_pull_requests() {
    let user = r#"{"login": "your-user"}"#.to_string();
    let (said, asked) = refusal(vec![(200, Vec::new(), user.clone()), (200, scopes("repo, workflow"), "{}".into()), (200, Vec::new(), user)]);
    assert_eq!(said, None);
    assert_eq!(asked, ["GET /user", "GET /rate_limit", "GET /user"]);
}

#[test]
fn a_token_github_does_not_accept_starts_nothing() {
    let refused = || (401, Vec::new(), r#"{"message": "Bad credentials"}"#.to_string());
    let (said, _) = refusal(vec![refused(), refused(), refused(), refused()]);
    assert_eq!(said.as_deref(), Some(
        "GitHub could not be reached, or it did not accept your sign-in — nothing started. Check your connection, then sign in again.\nSign in with an account that can push to the repository and open pull requests.\n  → sign in again: `gh auth login   # or saw auth app register`"
    ));
}

#[test]
fn a_token_with_too_few_scopes_names_what_it_cannot_do() {
    let user = r#"{"login": "your-user"}"#.to_string();
    let (said, _) = refusal(vec![(200, Vec::new(), user.clone()), (200, scopes("read:org"), "{}".into()), (200, Vec::new(), user)]);
    assert_eq!(said.as_deref(), Some(
        "your-user cannot be used for opening fix pull requests.\nSign in with an account that can push to the repository and open pull requests.\n  → sign in with an account that can push and open pull requests\n  → or give saw its own sign-in with that access: `saw auth app register`"
    ));
}

#[test]
fn an_app_sign_in_acts_with_the_installation_owning_the_repository_then_the_cli_sign_in() {
    let minted = |_: &str| Ok(Some("installation-token".to_string()));
    let unreachable = |slug: &str| Err(format!("the StayAwakeBot App cannot reach {slug}: install it."));
    let no_cli = || None;
    let cli = || Some("cli-token".to_string());
    let base = Some("base-token");
    assert_eq!(token_for_repository(base, Some("gh"), Some("your-org/your-repo"), &minted, &cli), (Some("base-token".into()), None));
    assert_eq!(token_for_repository(base, Some("github-app"), Some("your-org/your-repo"), &minted, &cli), (Some("installation-token".into()), None));
    assert_eq!(token_for_repository(base, Some("github-app"), Some("your-org/your-repo"), &unreachable, &cli), (Some("cli-token".into()), None));
    assert_eq!(
        token_for_repository(base, Some("github-app"), Some("your-org/your-repo"), &unreachable, &no_cli),
        (None, Some("the StayAwakeBot App cannot reach your-org/your-repo: install it.".into()))
    );
}
