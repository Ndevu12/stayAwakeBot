//! Runs `saw auth app register` for a new App: GitHub's manifest flow in the browser, the App's
//! file written here, and the report with its exit status.

use std::cell::RefCell;
use std::io::Write;

use saw_platform::network::github::app_manifest::DEFAULT_APP_NAME;
use saw_platform::network::github::app_register::{register_via_browser, Registering, MAIN_TIME_LIMITS};
use saw_platform::network::github::app_settings::config_path;
use saw_present::auth_output::register::{registered, registering, registration_stopped, NewApp};
use saw_present::auth_output::Drawing;
use saw_ui::live_output::{show_spinner_while, Typewriter};

use super::run::AuthRun;
use crate::arguments::Parsed;

const INCOMPLETE: u8 = 2;

/// Register a new App and report it, with the exit status: 1 when it was not installed.
pub fn register_new_app(parsed: &Parsed, needs: &AuthRun<'_>, drawing: Drawing, live: bool, streams: (&mut dyn Write, &mut (dyn Write + Send))) -> (String, u8) {
    let (out, err) = streams;
    let _ = Typewriter::new(out, live).line(&registering(drawing, !parsed.flag("no_browser")));
    let name = parsed.text("name").filter(|name| !name.is_empty()).unwrap_or(DEFAULT_APP_NAME);
    let shown = RefCell::new(out);
    let show_address = |address: &str| writeln!(shown.borrow_mut(), "open in your browser: {address}").is_ok();
    let with = Registering {
        env: needs.environment,
        fetch: needs.transport,
        open_browser: Some(if parsed.flag("no_browser") { &show_address } else { needs.open_browser }),
        limits: MAIN_TIME_LIMITS,
    };
    let outcome = show_spinner_while("waiting for GitHub (complete the flow in your browser)…", err, live, || register_via_browser(&with, name));
    match outcome {
        Err(why) => (registration_stopped(&why, drawing), INCOMPLETE),
        Ok(app) => {
            let shown = NewApp {
                id: app.id.display_text(),
                slug: app.slug.display_text(),
                installation_id: app.installation_id.clone(),
                install_url: app.install_url.clone(),
                config_path: config_path(needs.environment).display().to_string(),
            };
            (registered(&shown, drawing), u8::from(app.installation_id.is_none()))
        }
    }
}
