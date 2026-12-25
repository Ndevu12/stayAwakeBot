//! Tests for listing GitHub repositories page by page.

use std::cell::RefCell;

use saw_platform::network::github::repositories::{Account, Included, account_repositories, installation_repositories, own_repositories};
use saw_platform::network::github::ReadCause;
use saw_platform::network::{NetworkError, Request, Response};

const TOKEN: &str = "fake-token-for-tests";

/// Answers each request from a script in turn, an empty list once it runs out, keeping each address.
struct Scripted {
    answers: Vec<(u16, String)>,
    asked: RefCell<Vec<Request>>,
}

impl Scripted {
    fn new(answers: Vec<(u16, String)>) -> Scripted {
        Scripted { answers, asked: RefCell::new(Vec::new()) }
    }

    fn answer(&self, request: &Request) -> Result<Response, NetworkError> {
        let mut asked = self.asked.borrow_mut();
        let (status, body) = self.answers.get(asked.len()).cloned().unwrap_or((200, "[]".into()));
        asked.push(request.clone());
        Ok(Response { status, headers: Vec::new(), body: body.into_bytes() })
    }

    fn urls(&self) -> Vec<String> {
        self.asked.borrow().iter().map(|request| request.url.clone()).collect()
    }
}

fn repository(name: &str, fork: bool, archived: bool) -> String {
    format!(r#"{{"full_name": "your-user/{name}", "fork": {fork}, "archived": {archived}}}"#)
}

fn page(repositories: &[String]) -> (u16, String) {
    (200, format!("[{}]", repositories.join(", ")))
}

#[test]
fn an_accounts_pages_are_read_until_one_is_short_and_forks_and_archived_ones_are_left_out() {
    let full: Vec<String> = (0..100).map(|index| repository(&format!("r{index:03}"), index == 1, index == 2)).collect();
    let scripted = Scripted::new(vec![page(&full), page(&[repository("last", false, false)])]);
    let fetch = |request: &Request| scripted.answer(request);
    let listing = account_repositories(&fetch, Account::User("your-user"), Some(TOKEN), Included::default());
    assert_eq!(listing.failure, None);
    assert_eq!(listing.slugs.len(), 99);
    assert!(!listing.slugs.iter().any(|slug| slug.ends_with("r001") || slug.ends_with("r002")));
    assert_eq!(listing.slugs.last().map(String::as_str), Some("your-user/last"));
    assert_eq!(scripted.urls(), [
        "https://api.github.com/users/your-user/repos?per_page=100&page=1&type=all",
        "https://api.github.com/users/your-user/repos?per_page=100&page=2&type=all",
    ]);
    let headers = &scripted.asked.borrow()[0].headers;
    assert!(headers.contains(&("Authorization".to_string(), format!("Bearer {TOKEN}"))), "{headers:?}");
}

#[test]
fn forks_and_archived_ones_are_kept_when_asked() {
    let scripted = Scripted::new(vec![page(&[repository("fork", true, false), repository("old", false, true)])]);
    let fetch = |request: &Request| scripted.answer(request);
    let included = Included { forks: true, archived: true };
    let listing = account_repositories(&fetch, Account::Organization("your-org"), None, included);
    assert_eq!(listing.slugs, ["your-user/fork", "your-user/old"]);
    assert_eq!(scripted.urls(), ["https://api.github.com/orgs/your-org/repos?per_page=100&page=1&type=all"]);
    assert!(scripted.asked.borrow()[0].headers.iter().all(|(name, _)| name != "Authorization"));
}

#[test]
fn a_failed_page_ends_the_listing_and_keeps_what_was_read() {
    let full: Vec<String> = (0..100).map(|index| repository(&format!("r{index:03}"), false, false)).collect();
    let scripted = Scripted::new(vec![page(&full), (404, r#"{"message": "Not Found"}"#.into())]);
    let fetch = |request: &Request| scripted.answer(request);
    let listing = own_repositories(&fetch, Some(TOKEN), Included::default());
    assert_eq!(listing.slugs.len(), 100);
    let failure = listing.failure.expect("the second page failed");
    assert_eq!((failure.cause, failure.status), (ReadCause::NotFound, Some(404)));
    assert_eq!(scripted.urls()[1], "https://api.github.com/user/repos?per_page=100&page=2&affiliation=owner");
}

#[test]
fn an_installation_keeps_its_forks_and_reads_its_repositories_field() {
    let listed = format!(r#"{{"total_count": 2, "repositories": [{}, {}, 5]}}"#, repository("fork", true, false), repository("old", false, true));
    let scripted = Scripted::new(vec![(200, listed)]);
    let fetch = |request: &Request| scripted.answer(request);
    let listing = installation_repositories(&fetch, Some(TOKEN), false);
    assert_eq!(listing.slugs, ["your-user/fork"]);
    assert_eq!(scripted.urls(), ["https://api.github.com/installation/repositories?per_page=100&page=1"]);
}

#[test]
fn an_answer_that_is_not_a_list_is_a_failed_listing() {
    let scripted = Scripted::new(vec![(200, r#"{"message": "odd"}"#.into())]);
    let fetch = |request: &Request| scripted.answer(request);
    let listing = account_repositories(&fetch, Account::User("your-user"), None, Included::default());
    assert_eq!(listing.failure.map(|failure| failure.detail).as_deref(), Some("GitHub did not return a list of repositories"));
}
