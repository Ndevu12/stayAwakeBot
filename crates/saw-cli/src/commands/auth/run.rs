//! Runs `saw auth`: the sign-in's status, the App set up here, and registering an App.

use std::io::Write;

use saw_model::identity::intents::Intent;
use saw_platform::env::Environment;
use saw_platform::network::github::app_register::TimeLimits;
use saw_platform::network::github::app_settings::app_exists;
use saw_platform::network::github::sign_in::SignIn;
use saw_platform::network::Fetch;
use saw_platform::terminal::{columns, supports_color};
use saw_present::auth_output::app::app_show;
use saw_present::auth_output::register::{already_registered, app_gone};
use saw_present::auth_output::status::{signed_in_status, signed_out_status, status_document};
use saw_present::auth_output::Drawing;
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, show_spinner_while, LiveOutputAsked, Typewriter};
use saw_utils::local_time::Now;

use super::registering::register_new_app;
use super::session::{app_view, decisions, resolve_session};
use crate::arguments::Parsed;
use crate::commands::scan::with_app_minting;

const INCOMPLETE: u8 = 2;
const STATUS_INTENTS: [Intent; 3] = [Intent::ReadRemote, Intent::OpenFixPr, Intent::OpenGuardPr];

/// What a `saw auth` run needs from the system.
pub struct AuthRun<'a> {
    pub environment: &'a Environment,
    pub now: Now,
    pub output_is_terminal: bool,
    pub transport: Fetch<'a>,
    pub sign_in: &'a dyn Fn() -> SignIn,
    pub open_browser: &'a dyn Fn(&str) -> bool,
    /// How long registering a new App waits for each step in the browser.
    pub register_time_limits: TimeLimits,
}

/// Run a `saw auth` command line.
pub fn run(parsed: &Parsed, needs: &AuthRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let live = live_output_on(asked, environment_asked(needs.environment), needs.output_is_terminal);
    let drawing = Drawing { colour: supports_color(needs.environment, needs.output_is_terminal), width: columns(needs.environment) };
    let (report, code) = match (parsed.text("auth_cmd"), parsed.text("app_cmd")) {
        (None | Some("status"), _) => status(parsed.flag("json"), needs, drawing, live, err),
        (Some("app"), Some("show")) => {
            let (text, configured) = app_show(&app_view(needs.environment), drawing);
            (text, u8::from(!configured))
        }
        (Some("app"), Some("register")) => register(parsed, needs, drawing, live, (&mut *out, err)),
        _ => ("usage: saw auth status | saw auth app register | saw auth app show".to_string(), INCOMPLETE),
    };
    let _ = Typewriter::new(out, live && !parsed.flag("json")).line(&report);
    code
}

/// Report the sign-in, what it may do and the App set up here, with the exit status.
fn status(json: bool, needs: &AuthRun<'_>, drawing: Drawing, live: bool, err: &mut (dyn Write + Send)) -> (String, u8) {
    let (sign_in, session) = show_spinner_while("checking GitHub access…", err, live, || {
        let sign_in = (needs.sign_in)();
        let session = resolve_session(&sign_in, needs.transport, needs.environment);
        (sign_in, session)
    });
    for line in &sign_in.reported {
        let _ = writeln!(err, "{line}");
    }
    let gates = decisions(&session, &STATUS_INTENTS, needs.environment);
    let app = app_view(needs.environment);
    if json {
        return (status_document(&session, &gates, app.configured), u8::from(session.signed_in && !session.live));
    }
    if !session.signed_in {
        return (signed_out_status(&app, drawing), 0);
    }
    let guard_allowed = gates.iter().any(|gate| gate.intent == Intent::OpenGuardPr && gate.allowed);
    (signed_in_status(&session, &gates, &app, drawing), u8::from(session.live && !guard_allowed))
}

/// Point at installing the App already registered, else register a new one, with the exit status.
fn register(parsed: &Parsed, needs: &AuthRun<'_>, drawing: Drawing, live: bool, streams: (&mut dyn Write, &mut (dyn Write + Send))) -> (String, u8) {
    let (out, err) = streams;
    let app = app_view(needs.environment);
    if !parsed.flag("replace") && app.configured {
        let exists = show_spinner_while("checking your existing StayAwakeBot App on GitHub…", err, live, || {
            with_app_minting(needs.environment, needs.transport, needs.now, app_exists)
        });
        if exists != Some(false) {
            return (already_registered(&app, exists.is_some(), drawing), 0);
        }
        let _ = Typewriter::new(&mut *out, live).line(&app_gone(drawing));
    }
    register_new_app(parsed, needs, drawing, live, (out, err))
}
