//! Tests for answering GitHub's redirects while an App is registered.

use std::sync::PoisonError;

use saw_platform::network::github::app_callback::{answer, state_matches, Redirects, SharedRedirects};

const STATE: &str = "the-run-state";

fn answered(target: &str, shared: &SharedRedirects) -> u16 {
    answer(target, 8080, STATE, "StayAwakeBot", shared).status
}

fn kept(shared: &SharedRedirects) -> (Option<Result<String, String>>, Option<Result<String, String>>) {
    let redirects: std::sync::MutexGuard<'_, Redirects> = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
    (redirects.registration.clone(), redirects.installation.clone())
}

#[test]
fn the_start_page_posts_the_manifest_with_the_run_state() {
    let shared = SharedRedirects::default();
    let page = answer("/start", 8080, STATE, "Sandbox App", &shared);
    let html = String::from_utf8(page.html).unwrap();
    assert_eq!(page.status, 200);
    assert!(html.contains("action=\"https://github.com/settings/apps/new?state=the-run-state\""));
    assert!(html.contains("&quot;name&quot;: &quot;Sandbox App&quot;"));
    assert!(html.contains("&quot;setup_url&quot;: &quot;http://127.0.0.1:8080/setup?state=the-run-state&quot;"));
    assert!(html.contains("&quot;callback_urls&quot;: [&quot;http://127.0.0.1:8080/callback&quot;]"));
    assert_eq!(kept(&shared), (None, None));
}

#[test]
fn a_callback_without_the_run_state_is_refused() {
    for target in ["/callback?code=a-code", "/callback?state=&code=a-code", "/callback?state=the-run-statf&code=a-code"] {
        let shared = SharedRedirects::default();
        assert_eq!(answered(target, &shared), 400);
        assert_eq!(kept(&shared).0, Some(Err("state mismatch — possible CSRF; the callback was ignored".to_string())));
    }
}

#[test]
fn only_the_first_callback_counts() {
    let shared = SharedRedirects::default();
    assert_eq!(answered("/callback?state=the-run-state&code=first", &shared), 200);
    assert_eq!(answered("/callback?state=the-run-state&code=second", &shared), 200);
    assert_eq!(answered("/callback?state=wrong&code=third", &shared), 400);
    assert_eq!(kept(&shared).0, Some(Ok("first".to_string())));
}

#[test]
fn the_install_callback_brings_its_installation_or_why_not() {
    let shared = SharedRedirects::default();
    assert_eq!(answered("/setup?state=the-run-state&installation_id=456", &shared), 200);
    assert_eq!(kept(&shared).1, Some(Ok("456".to_string())));
    let missing = SharedRedirects::default();
    assert_eq!(answered("/setup?state=the-run-state&setup_action=install", &missing), 400);
    assert_eq!(kept(&missing).1, Some(Err("missing installation_id".to_string())));
    let refused = SharedRedirects::default();
    assert_eq!(answered("/setup?installation_id=456", &refused), 400);
    assert_eq!(kept(&refused).1, Some(Err("state mismatch — possible CSRF; the install callback was ignored".to_string())));
}

#[test]
fn any_other_path_is_not_found_and_changes_nothing() {
    let shared = SharedRedirects::default();
    assert_eq!(answered("/callbackx?state=the-run-state&code=a-code", &shared), 404);
    assert_eq!(answered("/favicon.ico", &shared), 404);
    assert_eq!(kept(&shared), (None, None));
}

#[test]
fn the_state_check_fails_closed() {
    assert!(state_matches(Some(STATE), STATE));
    assert!(!state_matches(None, STATE));
    assert!(!state_matches(Some(""), ""));
    assert!(!state_matches(Some("the-run-stat"), STATE));
}
