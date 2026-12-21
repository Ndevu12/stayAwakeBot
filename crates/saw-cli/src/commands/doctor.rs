//! `saw doctor`: the command line it accepts and the self-check it runs.

use std::io::Write;

use saw_engine::records::{Records, NOT_KEPT};
use saw_model::identity::intents::Intent;
use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::network::github::app_settings::{config_path, is_configured};
use saw_platform::network::github::sign_in::SignIn;
use saw_platform::network::Fetch;
use saw_platform::programs::on_path::program_on_path;
use saw_platform::sandbox::stores::Stores;
use saw_present::doctor_report::{doctor_document, doctor_report, DoctorFindings};
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, show_spinner_while, LiveOutputAsked, Typewriter};

use crate::arguments::{Command, Opt, Parsed};
use crate::commands::auth::session::{decisions, resolve_session};
use crate::commands::hook::show_status::account_git;
use crate::commands::shared_options;

/// Return the `doctor` command.
pub fn command() -> Command {
    Command {
        name: "doctor",
        aliases: &["d", "doc"],
        help: Some("self-check install + credentials"),
        description: "Check this install: that `saw` runs this copy, which GitHub credential it uses and whether that credential can open fix and guard pull requests, whether a saw GitHub App is set up, that saw's CI health tools are installed, and that saw can keep its records. `saw auth status` shows everything the credential can do.",
        examples: &[
            ("saw doctor", "the full self-check"),
            ("saw doctor -q", "print only the problems"),
            ("saw doctor --json", "machine-readable"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::flag(&["-q", "--quiet"], "quiet", "print only problems"),
        ],
        not_yet_available: false,
        ..Command::default()
    }
}

/// What a `saw doctor` run needs from the system.
pub struct DoctorRun<'a> {
    pub environment: &'a Environment,
    pub output_is_terminal: bool,
    pub transport: Fetch<'a>,
    pub sign_in: &'a dyn Fn() -> SignIn,
}

/// Run a `saw doctor` command line.
pub fn run(parsed: &Parsed, needs: &DoctorRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let live = live_output_on(asked, environment_asked(needs.environment), needs.output_is_terminal);
    let environment = needs.environment;
    let (sign_in, session, saw_on_path, health_tools_installed, records_not_kept) = show_spinner_while("checking install and credentials…", err, live, || {
        let saw_on_path = program_on_path("saw", environment).or_else(|| program_on_path("stayawake", environment));
        let sign_in = (needs.sign_in)();
        let session = resolve_session(&sign_in, needs.transport, environment);
        let health = program_on_path("stayawake-health-check", environment).is_some();
        (sign_in, session, saw_on_path.map(|path| path.display().to_string()), health, records_not_kept(environment))
    });
    for line in &sign_in.reported {
        let _ = writeln!(err, "{line}");
    }
    let gates = decisions(&session, &[Intent::OpenGuardPr, Intent::OpenFixPr], environment);
    let found = DoctorFindings {
        saw_on_path,
        session: &session,
        open_fix_pr: &gates[1],
        open_guard_pr: &gates[0],
        app_configured: is_configured(environment),
        app_config_path: config_path(environment).display().to_string(),
        health_tools_installed,
        records_not_kept,
        version: RELEASE,
    };
    if parsed.flag("json") {
        let _ = writeln!(out, "{}", doctor_document(&found));
    } else {
        let _ = Typewriter::new(out, live).line(&doctor_report(&found, parsed.flag("quiet")));
    }
    0
}

/// Say that saw keeps no records, when its record folder lies inside a git repository.
fn records_not_kept(environment: &Environment) -> Option<&'static str> {
    let Ok(git) = account_git(environment) else { return Some(NOT_KEPT) };
    let folder = Stores::new(environment).records_folder();
    Records::new(&folder, &git).kept().err().map(|not_kept| not_kept.says())
}
