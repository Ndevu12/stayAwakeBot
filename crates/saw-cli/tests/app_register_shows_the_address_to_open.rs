//! Tests that `saw auth app register --no-browser` shows the address to open in place of opening a
//! browser.
#![cfg(unix)]

use std::time::Duration;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::auth::{self, AuthRun};
use saw_cli::commands::scan::signed_out;
use saw_platform::network::github::app_register::TimeLimits;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const SHOWN: &str = "open in your browser: ";
const NOBODY_OPENS_IT: TimeLimits = TimeLimits { registration: Duration::from_millis(300), installation: Duration::from_millis(300) };

#[test]
fn with_no_browser_the_address_is_shown_and_no_browser_is_opened() {
    let isolated = Isolated::new("app-register-shown").unwrap();
    let argv: Vec<String> = ["auth", "app", "register", "--no-browser"].map(String::from).to_vec();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let github = |request: &Request| -> Result<Response, NetworkError> { panic!("GitHub was asked before the flow began: {}", request.url) };
    let needs = AuthRun {
        environment: isolated.sandbox().env(),
        now: NOW,
        output_is_terminal: false,
        transport: &github,
        sign_in: &signed_out,
        open_browser: &|url| panic!("a browser was opened at {url}"),
        register_time_limits: NOBODY_OPENS_IT,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    auth::run(&parsed, &needs, &mut out, &mut err);
    let said = String::from_utf8(out).unwrap();
    let shown: Vec<&str> = said.lines().filter_map(|line| line.strip_prefix(SHOWN)).collect();
    assert!(matches!(shown[..], [start] if start.starts_with("http://127.0.0.1:") && start.ends_with("/start")), "{said}");
    assert!(said.contains("open each address below in a browser") && !said.contains("a browser will open"), "{said}");
}
