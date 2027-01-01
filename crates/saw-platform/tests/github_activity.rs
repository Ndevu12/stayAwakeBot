//! Tests reading a repository's activity list: every page GitHub links as next, each event kept, a
//! failed page named, and a next page outside GitHub's API refused.

use std::cell::RefCell;

use saw_platform::network::github::ReadCause;
use saw_platform::network::github::activity::repository_activity;
use saw_platform::network::{NetworkError, Request, Response};
use saw_utils::json::value_writing::dumps;

const TOKEN: &str = "fake-token-for-tests";
const FIRST: &str = "https://api.github.com/repos/your-org/your-repo/activity?per_page=100";
const SECOND: &str = "https://api.github.com/repositories/7/activity?per_page=100&after=Y3Vyc29y";

/// Answers each request from a script in turn, keeping each address.
struct Scripted {
    answers: Vec<(u16, Option<String>, String)>,
    asked: RefCell<Vec<String>>,
}

impl Scripted {
    fn new(answers: Vec<(u16, Option<String>, String)>) -> Scripted {
        Scripted { answers, asked: RefCell::new(Vec::new()) }
    }

    fn answer(&self, request: &Request) -> Result<Response, NetworkError> {
        let mut asked = self.asked.borrow_mut();
        let (status, link, body) = self.answers.get(asked.len()).cloned().expect("a scripted answer");
        asked.push(request.url.clone());
        let headers = link.map(|link| vec![("Link".to_string(), link)]).unwrap_or_default();
        Ok(Response { status, headers, body: body.into_bytes() })
    }
}

fn next(address: &str) -> Option<String> {
    Some(format!(r#"<{address}>; rel="next", <https://api.github.com/repositories/7/activity?per_page=100>; rel="first""#))
}

#[test]
fn every_linked_page_is_read_and_each_event_is_kept_as_github_wrote_it() {
    let first = r#"[{"id": 2, "before": "b", "after": "c", "actor": {"login": "someone"}}]"#;
    let second = r#"[{"id": 1, "before": "a", "after": "b", "actor": null}]"#;
    let scripted = Scripted::new(vec![(200, next(SECOND), first.into()), (200, None, second.into())]);
    let fetch = |request: &Request| scripted.answer(request);
    let events = repository_activity(&fetch, "your-org/your-repo", Some(TOKEN)).unwrap();
    let written: Vec<String> = events.iter().map(|event| dumps(event).unwrap()).collect();
    assert_eq!(written, [r#"{"id": 2, "before": "b", "after": "c", "actor": {"login": "someone"}}"#, r#"{"id": 1, "before": "a", "after": "b", "actor": null}"#]);
    assert_eq!(*scripted.asked.borrow(), [FIRST, SECOND]);
}

#[test]
fn a_failed_page_ends_the_read_with_its_cause() {
    let scripted = Scripted::new(vec![(200, next(SECOND), "[]".into()), (404, None, r#"{"message": "Not Found"}"#.into())]);
    let fetch = |request: &Request| scripted.answer(request);
    assert_eq!(repository_activity(&fetch, "your-org/your-repo", None).unwrap_err().cause, ReadCause::NotFound);
}

#[test]
fn an_answer_that_is_not_a_list_is_a_failure() {
    let scripted = Scripted::new(vec![(200, None, r#"{"message": "moved"}"#.into())]);
    let fetch = |request: &Request| scripted.answer(request);
    assert_eq!(repository_activity(&fetch, "your-org/your-repo", None).unwrap_err().cause, ReadCause::HttpError);
}

#[test]
fn a_next_page_outside_githubs_api_is_refused_and_never_asked() {
    let scripted = Scripted::new(vec![(200, next("https://example.invalid/repos/your-org/your-repo/activity"), "[]".into())]);
    let fetch = |request: &Request| scripted.answer(request);
    assert_eq!(repository_activity(&fetch, "your-org/your-repo", None).unwrap_err().cause, ReadCause::HttpError);
    assert_eq!(scripted.asked.borrow().len(), 1);
}
