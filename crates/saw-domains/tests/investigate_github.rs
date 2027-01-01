//! Tests for reading an account's repositories from GitHub for a collection.

use saw_domains::investigate::collect::{ActivitySource, GithubActivity};
use saw_platform::network::github::repositories::Account;
use saw_platform::network::{NetworkError, Request, Response};

const LISTING: &str = r#"[{"full_name": "your-user/own", "fork": false, "archived": false}, {"full_name": "your-user/forked", "fork": true, "archived": false}, {"full_name": "someone-else/shared", "fork": false, "archived": false}]"#;

fn listed(_: &Request) -> Result<Response, NetworkError> {
    Ok(Response { status: 200, headers: Vec::new(), body: LISTING.as_bytes().to_vec() })
}

#[test]
fn a_users_own_fork_is_investigated_and_another_owners_repository_is_not() {
    let source = GithubActivity { fetch: &listed, token: None };
    assert_eq!(source.repositories(Account::User("your-user")), Ok(vec!["your-user/own".to_string(), "your-user/forked".to_string()]), "case 1");
}
