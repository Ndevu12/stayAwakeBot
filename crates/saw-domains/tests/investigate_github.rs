//! Tests for reading an account's repositories from GitHub for a collection.

use saw_domains::investigate::collect::{ActivitySource, GithubActivity};
use saw_platform::network::github::repositories::Account;
use saw_platform::network::{NetworkError, Request, Response};

const PUBLIC_LISTING: &str = r#"[{"full_name": "your-user/own", "fork": false, "archived": false}, {"full_name": "your-user/forked", "fork": true, "archived": false}, {"full_name": "someone-else/shared", "fork": false, "archived": false}]"#;
const OWN_LISTING: &str = r#"[{"full_name": "your-user/own", "fork": false, "archived": false}, {"full_name": "your-user/private", "private": true, "fork": false, "archived": false}, {"full_name": "your-user/forked", "fork": true, "archived": false}, {"full_name": "someone-else/shared", "fork": false, "archived": false}]"#;

fn answered(status: u16, body: &str) -> Result<Response, NetworkError> {
    Ok(Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
}

/// A GitHub that serves the public listing of any account, and the own listing and the account of a
/// sign-in as `Your-User`.
fn github(request: &Request) -> Result<Response, NetworkError> {
    let path = request.url.trim_start_matches("https://api.github.com");
    match path.split_once('?').map_or(path, |(path, _)| path) {
        "/user" => answered(200, r#"{"login": "Your-User"}"#),
        "/user/repos" => answered(200, OWN_LISTING),
        _ => answered(200, PUBLIC_LISTING),
    }
}

fn unanswered_account(request: &Request) -> Result<Response, NetworkError> {
    if request.url.ends_with("/user") { answered(502, "{}") } else { github(request) }
}

fn listed(source: &GithubActivity<'_>, user: &str) -> Result<Vec<String>, String> {
    source.repositories(Account::User(user))
}

#[test]
fn a_users_own_fork_is_investigated_and_another_owners_repository_is_not() {
    let source = GithubActivity { fetch: &github, token: None };
    assert_eq!(listed(&source, "your-user"), Ok(vec!["your-user/own".to_string(), "your-user/forked".to_string()]), "case 1");
}

#[test]
fn the_signed_in_user_is_investigated_with_their_private_repositories_and_forks() {
    let source = GithubActivity { fetch: &github, token: Some("sign-in") };
    let own = ["your-user/own", "your-user/private", "your-user/forked"].map(String::from).to_vec();
    assert_eq!(listed(&source, "your-user"), Ok(own), "case 1");
    assert_eq!(listed(&source, "someone-else"), Ok(vec!["someone-else/shared".to_string()]), "case 2");
    let unanswered = GithubActivity { fetch: &unanswered_account, token: Some("sign-in") };
    assert!(listed(&unanswered, "your-user").is_err(), "case 3");
}
