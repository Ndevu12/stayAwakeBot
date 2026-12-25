//! Answers GitHub's redirects to the loopback server while an App is registered: the start page and
//! the two callbacks, each checked against the run's state value.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::app_manifest::{build_manifest, start_page, titled_page};
use crate::network::loopback::Page;
use crate::network::proxy::unquote;

/// What a redirect brought: GitHub's code or installation id, or why it gave none.
pub type Arrival = Result<String, String>;

/// The redirects GitHub sent, each kept from its first arrival.
#[derive(Debug, Default)]
pub struct Redirects {
    pub registration: Option<Arrival>,
    pub installation: Option<Arrival>,
}

/// The redirects, shared between the server and the run waiting on them.
pub type SharedRedirects = Arc<(Mutex<Redirects>, Condvar)>;

/// Answer one GET to the loopback server and keep what a callback brought.
pub fn answer(target: &str, port: u16, state: &str, name: &str, shared: &SharedRedirects) -> Page {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let fields = query_fields(query.split('#').next().unwrap_or_default());
    let field = |key: &str| fields.iter().find(|(found, _)| found == key).map(|(_, value)| value.clone());
    let state_ok = state_matches(field("state").as_deref(), state);
    match path {
        "/" | "/start" => {
            let manifest = build_manifest(
                &format!("http://127.0.0.1:{port}/callback"),
                &format!("http://127.0.0.1:{port}/setup?state={state}"),
                name,
            );
            Page { status: 200, html: start_page(&manifest, &format!("https://github.com/settings/apps/new?state={state}")).into_bytes() }
        }
        "/callback" => {
            let (arrival, page) = if !state_ok {
                (Err("state mismatch — possible CSRF; the callback was ignored".into()), refused("Registration rejected"))
            } else if let Some(code) = field("code") {
                (Ok(code), welcomed("StayAwakeBot App registered", "Next: GitHub will open the <strong>install</strong> page. Pick the account/repos, then you will return here automatically."))
            } else {
                (Err(field("error_description").or(field("error")).unwrap_or_else(|| "unknown".into())), failed("Registration failed"))
            };
            keep_first(shared, |redirects| &mut redirects.registration, arrival);
            page
        }
        "/setup" => {
            let (arrival, page) = if !state_ok {
                (Err("state mismatch — possible CSRF; the install callback was ignored".into()), refused("Install rejected"))
            } else if let Some(installation_id) = field("installation_id") {
                (Ok(installation_id), welcomed("StayAwakeBot App installed", "You can close this tab and return to the terminal."))
            } else {
                let why = field("error_description").or(field("error")).unwrap_or_else(|| "missing installation_id".into());
                (Err(why), failed("Install callback incomplete"))
            };
            keep_first(shared, |redirects| &mut redirects.installation, arrival);
            page
        }
        _ => Page { status: 404, html: Vec::new() },
    }
}

/// Wait for a redirect until the time limit passes, none when it did not arrive.
pub fn waited(shared: &SharedRedirects, limit: Duration, arrived: impl Fn(&Redirects) -> Option<Arrival>) -> Option<Arrival> {
    let (lock, signal) = &**shared;
    let deadline = Instant::now() + limit;
    let mut redirects = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if let Some(found) = arrived(&redirects) {
            return Some(found);
        }
        let left = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
        redirects = signal.wait_timeout(redirects, left).unwrap_or_else(PoisonError::into_inner).0;
    }
}

/// Keep a callback's arrival unless one came before it, and wake the run waiting on it.
fn keep_first(shared: &SharedRedirects, slot: impl Fn(&mut Redirects) -> &mut Option<Arrival>, arrival: Arrival) {
    let (lock, signal) = &**shared;
    let mut redirects = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = slot(&mut redirects);
    if kept.is_none() {
        *kept = Some(arrival);
    }
    signal.notify_all();
}

/// Tell whether a request's state value is the run's, failing closed on a missing one, comparing
/// every byte whatever the first difference.
pub fn state_matches(given: Option<&str>, state: &str) -> bool {
    let Some(given) = given.filter(|given| !given.is_empty()) else { return false };
    given.len() == state.len() && given.bytes().zip(state.bytes()).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
}

/// Read a query's fields, decoded, dropping the ones with no value.
fn query_fields(query: &str) -> Vec<(String, String)> {
    let decoded = |text: &str| unquote(&text.replace('+', " "));
    query.split('&').filter_map(|pair| pair.split_once('=')).map(|(key, value)| (decoded(key), decoded(value))).filter(|(_, value)| !value.is_empty()).collect()
}

/// Build a page that says the step went through.
fn welcomed(title: &str, body: &str) -> Page {
    Page { status: 200, html: titled_page(title, body) }
}

/// Build a page that says a callback's state check failed.
fn refused(title: &str) -> Page {
    Page { status: 400, html: titled_page(title, "Anti-CSRF state check failed — return to the terminal.") }
}

/// Build a page that says GitHub reported no result.
fn failed(title: &str) -> Page {
    Page { status: 400, html: titled_page(title, "Return to the terminal for details.") }
}
