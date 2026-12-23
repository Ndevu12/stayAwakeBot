//! Runs the `saw guard check`, `saw guard setup` and `saw guard drift` command lines.

use std::io::Write;

use saw_platform::env::Environment;
use saw_platform::network::github::sign_in::SignIn;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::terminal::{columns, supports_color};
use saw_present::advisory_database::did_not_complete;
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, LiveOutputAsked};

use super::sweep::SweepShape;
use super::{check_run, drift_run, setup_run};
use crate::arguments::{Parsed, Value};

pub(super) const UNHEALTHY: u8 = 1;
pub(super) const REFUSED: u8 = 2;
pub(super) const NOT_PORTED: u8 = 3;
const DID_NOT_RUN: u8 = 4;

/// Sends one request to GitHub, from any of a sweep's workers.
pub type SharedFetch<'a> = &'a (dyn Fn(&Request) -> Result<Response, NetworkError> + Sync);

/// Gives the token to act on one repository with, from any of a sweep's workers.
pub type ActingToken<'a> = &'a (dyn Fn(Option<&str>, Option<&str>, Option<&str>) -> (Option<String>, Option<String>) + Sync);

/// What a `saw guard` run needs from the program that starts it.
pub struct GuardRun<'a> {
    /// The environment the run reads saw's folders, the home folder and the GitHub variables from.
    pub environment: &'a Environment,
    /// Whether standard output is a terminal.
    pub output_is_terminal: bool,
    /// Whether standard error is a terminal.
    pub error_is_terminal: bool,
    /// Sends each request to GitHub: the system's `curl` in use, a script in a test.
    pub transport: SharedFetch<'a>,
    /// Finds the GitHub sign-in the run acts with.
    pub sign_in: &'a dyn Fn() -> SignIn,
    /// Gives the token to act on a repository with, or why none reaches it, from the base token, its source and the `owner/name`.
    pub acting_token: ActingToken<'a>,
}

/// Run a `saw guard` command line on the output and error streams, giving the exit status.
pub fn run(parsed: &Parsed, needs: &GuardRun<'_>, out: &mut (dyn Write + Send), err: &mut (dyn Write + Send)) -> u8 {
    let ran = match parsed.text("guard_command") {
        Some("check") => check_run::checked(parsed, needs, out, err),
        Some("drift") => drift_run::drifted(parsed, needs, out, err),
        Some("setup") => setup_run::set_up(parsed, needs, out, err),
        _ => {
            let _ = writeln!(err, "saw: this command is not yet available in this build");
            return NOT_PORTED;
        }
    };
    ran.unwrap_or_else(|error| {
        let _ = writeln!(err, "{}", did_not_complete("guard", "OSError", &error.to_string()));
        DID_NOT_RUN
    })
}

/// Shape a sweep shown on a stream: live output and colour as that stream and the line ask.
pub(super) fn sweep_shape(parsed: &Parsed, needs: &GuardRun<'_>, verb: &'static str, on_a_terminal: bool) -> SweepShape {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let jobs = match parsed.values.get("jobs") {
        Some(Value::Whole(count)) => count.to_i64(),
        _ => None,
    };
    let environment = needs.environment.clone();
    SweepShape {
        verb,
        live: live_output_on(asked, environment_asked(needs.environment), on_a_terminal),
        colour: supports_color(needs.environment, on_a_terminal),
        jobs,
        width: Box::new(move || columns(&environment)),
    }
}
