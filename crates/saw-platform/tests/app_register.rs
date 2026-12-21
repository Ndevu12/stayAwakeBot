//! Tests for registering a new GitHub App, with a stand-in browser that calls the loopback server on
//! 127.0.0.1 and a stand-in GitHub API.
#![cfg(unix)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use saw_platform::env::Environment;
use saw_platform::network::github::app_register::{register_via_browser, Registered, Registering, TimeLimits};
use saw_platform::network::github::app_settings::config_path;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::{run, Invocation};
use saw_platform::sandbox::Isolated;

const KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n";
const CONVERTED: &str = r#"{"id": 123, "slug": "sandbox-app", "name": "Sandbox App", "pem": "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n"}"#;
const SHORT: TimeLimits = TimeLimits { registration: Duration::from_secs(20), installation: Duration::from_millis(300) };

/// Fetch a loopback address with curl and give the page.
fn curl(url: &str) -> String {
    let args = ["-s", "--noproxy", "*", url].map(String::from).to_vec();
    let env = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
    let invocation = Invocation { program: PathBuf::from("/usr/bin/curl"), args, env, timeout: Duration::from_secs(20), ..Invocation::default() };
    String::from_utf8(run(&invocation).unwrap().stdout).unwrap()
}

/// A browser stand-in: it reads the run's state from the start page, sends the registration
/// callback, and answers the install page with the install callback when one is given.
struct StandInBrowser {
    callback: &'static str,
    install: Option<&'static str>,
    server: RefCell<Option<(String, String)>>,
    opened: RefCell<Vec<String>>,
}

impl StandInBrowser {
    fn new(callback: &'static str, install: Option<&'static str>) -> StandInBrowser {
        StandInBrowser { callback, install, server: RefCell::new(None), opened: RefCell::new(Vec::new()) }
    }

    fn open(&self, url: &str) -> bool {
        self.opened.borrow_mut().push(url.to_string());
        if let Some(base) = url.strip_suffix("/start") {
            let page = curl(url);
            let state = page.split("apps/new?state=").nth(1).and_then(|rest| rest.split('"').next()).unwrap().to_string();
            curl(&format!("{base}/callback?state={state}&{}", self.callback));
            *self.server.borrow_mut() = Some((base.to_string(), state));
        } else if let (Some(install), Some((base, state))) = (self.install, self.server.borrow().clone()) {
            curl(&format!("{base}/setup?state={state}&{install}"));
        }
        true
    }
}

fn environment(sandbox: &Isolated) -> Environment {
    Environment::from_variables(sandbox.sandbox().env().variables().clone())
}

fn registered(env: &Environment, browser: &StandInBrowser, answer: (u16, &str), sent: &RefCell<Vec<Request>>) -> Result<Registered, String> {
    let github = |request: &Request| -> Result<Response, NetworkError> {
        sent.borrow_mut().push(request.clone());
        Ok(Response { status: answer.0, headers: Vec::new(), body: answer.1.as_bytes().to_vec() })
    };
    let open = |url: &str| browser.open(url);
    let with = Registering { env, fetch: &github, open_browser: Some(&open), limits: SHORT };
    register_via_browser(&with, "StayAwakeBot")
}

#[test]
fn a_new_app_is_converted_written_owner_only_and_installed() {
    let sandbox = Isolated::new("app-register-installed").unwrap();
    let env = environment(&sandbox);
    let (browser, sent) = (StandInBrowser::new("code=the-code", Some("installation_id=456&setup_action=install")), RefCell::new(Vec::new()));
    let app = registered(&env, &browser, (201, CONVERTED), &sent).unwrap();
    let request = sent.borrow()[0].clone();
    assert_eq!((request.method.as_str(), request.url.as_str()), ("POST", "https://api.github.com/app-manifests/the-code/conversions"));
    assert_eq!((request.body.as_deref(), request.timeout), (Some(&b"{}"[..]), Duration::from_secs(30)));
    assert!(request.headers.contains(&("Content-Type".to_string(), "application/json".to_string())));
    assert!(!request.headers.iter().any(|(name, _)| name == "Authorization"));
    assert_eq!(sent.borrow().len(), 1);
    assert_eq!(browser.opened.borrow()[1], "https://github.com/apps/sandbox-app/installations/new");
    assert_eq!(app.installation_id.as_deref(), Some("456"));
    assert!(!format!("{app:?}").contains("not-a-real-key"));
    let path = config_path(&env);
    let written = std::fs::read_to_string(&path).unwrap();
    let key = KEY.replace('\n', "\\n");
    let expected = format!("{{\n  \"app_id\": \"123\",\n  \"private_key_pem\": \"{key}\",\n  \"installation_id\": \"456\",\n  \"slug\": \"sandbox-app\",\n  \"name\": \"Sandbox App\"\n}}\n");
    assert_eq!(written, expected);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn an_app_not_installed_in_time_is_still_written_with_no_installation() {
    let sandbox = Isolated::new("app-register-not-installed").unwrap();
    let env = environment(&sandbox);
    let (browser, sent) = (StandInBrowser::new("code=the-code", None), RefCell::new(Vec::new()));
    let app = registered(&env, &browser, (201, CONVERTED), &sent).unwrap();
    assert_eq!((app.installation_id, app.install_url.as_str()), (None, "https://github.com/apps/sandbox-app/installations/new"));
    let written = std::fs::read_to_string(config_path(&env)).unwrap();
    assert!(written.contains("\"installation_id\": null,"));
}

#[test]
fn a_failed_conversion_leaves_no_key_behind() {
    for (answer, why) in [
        ((422, r#"{"message": "bad code"}"#), r#"manifest conversion failed (422): {"message": "bad code"}"#),
        ((201, r#"{"id": 123, "slug": "sandbox-app"}"#), "conversion response missing id/pem"),
    ] {
        let sandbox = Isolated::new("app-register-refused").unwrap();
        let env = environment(&sandbox);
        let (browser, sent) = (StandInBrowser::new("code=the-code", None), RefCell::new(Vec::new()));
        assert_eq!(registered(&env, &browser, answer, &sent).unwrap_err(), why);
        assert!(!config_path(&env).exists());
        assert_eq!(browser.opened.borrow().len(), 1);
    }
}

#[test]
fn with_no_browser_nothing_is_opened_and_the_wait_names_the_address() {
    let sandbox = Isolated::new("app-register-no-browser").unwrap();
    let env = environment(&sandbox);
    let github = |_: &Request| -> Result<Response, NetworkError> { panic!("nothing is fetched before GitHub's redirect") };
    let limits = TimeLimits { registration: Duration::from_millis(200), installation: Duration::from_millis(200) };
    let why = register_via_browser(&Registering { env: &env, fetch: &github, open_browser: None, limits }, "StayAwakeBot").unwrap_err();
    assert!(why.starts_with("timed out waiting for GitHub redirect (open http://127.0.0.1:"), "{why}");
    assert!(why.ends_with("/start manually and retry)"), "{why}");
    assert!(!config_path(&env).exists());
}
