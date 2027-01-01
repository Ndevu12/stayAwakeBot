//! The `saw` command.

use std::io;
use std::sync::Arc;

use saw_cli::arguments::{self, Outcome, Parsed};
use saw_cli::commands;
use saw_cli::commands::audit;
use saw_cli::commands::auth::{self, AuthRun};
use saw_cli::commands::doctor::{self, DoctorRun};
use saw_cli::commands::db::{self, DbRun};
use saw_cli::commands::guard::{self, GuardRun};
use saw_cli::commands::harden::{self, HardenRun};
use saw_cli::commands::hook::run_event::{self, HookRun};
use saw_cli::commands::hook::show_status::{self, HookReportRun};
use saw_cli::commands::hook::{install_report, repair_report, uninstall_report};
use saw_cli::commands::scan;
use saw_cli::in_process::{self, command_name, remind_of_the_watcher, say_path_left_out, say_refused};
use saw_cli::mcp;
use saw_cli::run_record::recorded;
use saw_engine::policy::advisory_update::OsvExports;
use saw_platform::clock;
use saw_platform::env::{process_environment, Environment};
use saw_platform::network::github::app_register::MAIN_TIME_LIMITS;
use saw_platform::network::{self, Request};
use saw_platform::programs::browser::open_in_browser;
use saw_platform::programs::standard_input::answered_until_closed;
use saw_platform::programs::ExitCode;
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
use saw_platform::search_paths::SearchRules;
use saw_platform::os_text::os_text;
use saw_platform::own_search_path::path_entries_left_out;
use saw_platform::terminal::{self, StandardStream};
use saw_present::command_line::help;
use saw_utils::encodings::surrogate_text::SurrogateText;

const REFUSED: u8 = 2;
const DID_NOT_RUN: u8 = 4;

fn main() -> ExitCode {
    say_path_left_out(&path_entries_left_out());
    let mut argv: Vec<SurrogateText> = std::env::args_os().skip(1).map(|word| os_text(&word)).collect();
    if argv.first().is_some_and(|word| word.view().is("sec")) {
        argv.remove(0);
    }
    match arguments::parse(&commands::root(), &argv) {
        Ok(Outcome::Version) => {
            println!("{}", in_process::version_line());
            ExitCode::SUCCESS
        }
        Ok(Outcome::Help(path)) => {
            let (command, prog) = commands::command_at(&commands::root(), &path);
            print!("{}", help::render(&command, &prog, terminal::columns(&Environment::from_process())));
            ExitCode::SUCCESS
        }
        Ok(Outcome::Run(parsed)) => {
            remind_of_the_watcher(&parsed);
            run_command(&parsed, &argv)
        }
        Err(refused) => {
            say_refused(&refused);
            ExitCode::from(REFUSED)
        }
    }
}

/// Run a parsed command line, or say this build does not run that command yet.
fn run_command(parsed: &Parsed, argv: &[SurrogateText]) -> ExitCode {
    match command_name(parsed) {
        "" => Some(printed(parsed, commands::intro::welcome)),
        "intro" => Some(printed(parsed, |environment, terminal, out| commands::intro::run(parsed, environment, terminal, out))),
        "capabilities" => Some(printed(parsed, |environment, terminal, out| {
            commands::capabilities::run(parsed, &commands::root(), environment, terminal, out)
        })),
        "completion" => Some(printed(parsed, |environment, terminal, out| {
            commands::completion::run(parsed, &commands::root(), environment, terminal, out)
        })),
        "search" => Some(printed(parsed, |environment, terminal, out| commands::search::run(parsed, environment, terminal, out))),
        "serve" => Some(answered_until_closed(|input| {
            mcp::with_session_needs(|needs| ExitCode::from(commands::serve::run(parsed, needs, input, &mut io::stdout(), &mut io::stderr())))
        })),
        "audit" => Some(run_audit(parsed, argv)),
        "auth" => Some(run_auth(parsed)),
        "doctor" => Some(run_doctor(parsed)),
        "db" => Some(run_db(parsed)),
        "guard" => Some(run_guard(parsed)),
        "mcp" => Some(mcp::answer_on_standard_streams()),
        "scan" => Some(run_scan(parsed, argv)),
        "fix" => Some(run_with_fix_needs("fix", |needs| commands::fix::run(parsed, needs))),
        "discard" => Some(run_with_fix_needs("discard", |needs| commands::discard::run(parsed, needs))),
        "investigate" => Some(run_with_fix_needs("investigate", |needs| commands::investigate::run(parsed, needs))),
        "harden" => run_harden(parsed),
        "govern" if parsed.text("govern_action") == Some("classify") => Some(run_govern_classify(parsed)),
        "govern" => commands::govern::run(parsed),
        "hook" if parsed.text("hook_command") == Some("run") => run_hook(parsed),
        "hook" if parsed.text("hook_command") == Some("status") => run_hook_report(parsed, "status", show_status::run),
        "hook" if parsed.text("hook_command") == Some("install") => run_hook_report(parsed, "install", install_report::run),
        "hook" if parsed.text("hook_command") == Some("uninstall") => run_hook_report(parsed, "uninstall", uninstall_report::run),
        "hook" if parsed.text("hook_command") == Some("repair") => run_hook_report(parsed, "repair", repair_report::run),
        "watch" => Some(ExitCode::from(commands::watch::on_this_machine::run_watch_command(
            parsed,
            &Environment::from_process(),
            &mut io::stdout().lock(),
            &mut io::stderr(),
            (StandardStream::Output.is_terminal(), StandardStream::Error.is_terminal()),
        ))),
        _ => None,
    }
    .unwrap_or_else(in_process::not_yet_available)
}

/// Run a command that prints on standard output with the system's environment, saying when the
/// output could not be written.
fn printed(parsed: &Parsed, print: impl FnOnce(&Environment, bool, &mut dyn io::Write) -> io::Result<u8>) -> ExitCode {
    match print(&Environment::from_process(), StandardStream::Output.is_terminal(), &mut io::stdout().lock()) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            let named = std::iter::once("saw").chain(parsed.command.first().map(String::as_str)).collect::<Vec<_>>().join(" ");
            eprintln!("{named}: the command did not complete. OSError: {error}");
            ExitCode::from(DID_NOT_RUN)
        }
    }
}

/// Run a `saw audit` command line with the system's environment, clock, programs and network, and
/// add it to the run history.
fn run_audit(parsed: &Parsed, argv: &[SurrogateText]) -> ExitCode {
    ExitCode::from(recorded(parsed, argv, |heard| audit::audited_into(parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal(), heard)))
}

/// Run a `saw db` command line with the system's environment, clock and the advisory host.
fn run_db(parsed: &Parsed) -> ExitCode {
    let environment = Environment::from_process();
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw db: the command did not complete. OSError: {error}");
            return ExitCode::from(DID_NOT_RUN);
        }
    };
    let exports = OsvExports { environment: process_environment() };
    let needs = DbRun { environment: &environment, now, exports: &exports, output_is_terminal: StandardStream::Output.is_terminal(), error_is_terminal: StandardStream::Error.is_terminal() };
    ExitCode::from(db::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()))
}

/// Run a `saw auth` command line with the system's environment, clock, network and GitHub sign-in.
fn run_auth(parsed: &Parsed) -> ExitCode {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw auth: the command did not complete. OSError: {error}");
            return ExitCode::from(DID_NOT_RUN);
        }
    };
    let sign_in = || scan::github_sign_in(&environment, &transport, now);
    let open_browser = |url: &str| open_in_browser(url, &environment, MAIN_TIME_LIMITS.registration);
    let needs = AuthRun { environment: &environment, now, output_is_terminal: StandardStream::Output.is_terminal(), transport: &transport, sign_in: &sign_in, open_browser: &open_browser, register_time_limits: MAIN_TIME_LIMITS };
    ExitCode::from(auth::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()))
}

/// Run a `saw doctor` command line with the system's environment, network and GitHub sign-in.
fn run_doctor(parsed: &Parsed) -> ExitCode {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let sign_in = || match clock::now() {
        Ok(now) => scan::github_sign_in(&environment, &transport, now),
        Err(_) => scan::signed_out(),
    };
    let needs = DoctorRun { environment: &environment, output_is_terminal: StandardStream::Output.is_terminal(), transport: &transport, sign_in: &sign_in };
    ExitCode::from(doctor::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()))
}

/// Run a `saw guard` command line with the system's environment, network and GitHub sign-in.
fn run_guard(parsed: &Parsed) -> ExitCode {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let sign_in = || match clock::now() {
        Ok(now) => scan::github_sign_in(&environment, &transport, now),
        Err(_) => scan::signed_out(),
    };
    let needs = GuardRun {
        environment: &environment,
        output_is_terminal: StandardStream::Output.is_terminal(),
        error_is_terminal: StandardStream::Error.is_terminal(),
        transport: &transport,
        sign_in: &sign_in,
        acting_token: &|token, source, slug| commands::fix::repository_token(token, source, slug, &environment),
    };
    ExitCode::from(guard::run(parsed, &needs, &mut io::stdout(), &mut io::stderr()))
}

/// Run a `saw harden` command line with the system's environment, none for a form not built yet.
/// Run a `saw hook run` event with the system's environment, clock and installed auditors, or None
/// when the clock cannot be read.
fn run_hook(parsed: &Parsed) -> Option<ExitCode> {
    let environment = Environment::from_process();
    let now = clock::now().ok()?;
    let needs = HookRun {
        environment: &environment,
        now,
        auditors: Arc::new(SystemAuditors::new(&environment, &SearchRules::for_this_process(&environment), AUDITOR_TIME_LIMIT)),
        colour: terminal::supports_color(&environment, StandardStream::Error.is_terminal()),
        error_is_terminal: StandardStream::Error.is_terminal(),
    };
    run_event::run(parsed, &needs, &mut io::stderr()).map(ExitCode::from)
}

/// Answer a `saw govern classify` command line with the system's environment and standard streams.
fn run_govern_classify(parsed: &Parsed) -> ExitCode {
    let environment = saw_git::command_typing::text_environment::environment_as_text(std::env::vars_os());
    match answered_until_closed(|input| commands::govern::classify::run(parsed, environment.as_ref(), input, &mut io::stdout().lock())) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("saw govern classify: the command did not complete. OSError: {error}");
            ExitCode::from(DID_NOT_RUN)
        }
    }
}

/// The shape of a `saw hook` report command.
type HookReport = fn(&Parsed, &HookReportRun<'_>, &mut dyn io::Write, &mut (dyn io::Write + Send)) -> io::Result<u8>;

/// Run a `saw hook` report command line with the system's environment.
fn run_hook_report(parsed: &Parsed, subcommand: &str, report: HookReport) -> Option<ExitCode> {
    let environment = Environment::from_process();
    let needs = HookReportRun {
        environment: &environment,
        output_is_terminal: StandardStream::Output.is_terminal(),
        error_is_terminal: StandardStream::Error.is_terminal(),
    };
    match report(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()) {
        Ok(status) => Some(ExitCode::from(status)),
        Err(error) => {
            eprintln!("saw hook {subcommand}: the command did not complete. OSError: {error}");
            Some(ExitCode::from(DID_NOT_RUN))
        }
    }
}

fn run_harden(parsed: &Parsed) -> Option<ExitCode> {
    let environment = Environment::from_process();
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw harden: the command did not complete. OSError: {error}");
            return Some(ExitCode::from(DID_NOT_RUN));
        }
    };
    let needs = HardenRun {
        environment: &environment,
        now,
        output_is_terminal: StandardStream::Output.is_terminal(),
        error_is_terminal: StandardStream::Error.is_terminal(),
    };
    harden::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()).map(ExitCode::from)
}

/// Run a `saw fix` or `saw discard` command line with the system's environment, clock and auditors.
fn run_with_fix_needs(command: &str, run: impl FnOnce(&commands::fix::FixRun<'_>) -> u8) -> ExitCode {
    let environment = Environment::from_process();
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw {command}: the command did not complete. OSError: {error}");
            return ExitCode::from(DID_NOT_RUN);
        }
    };
    let auditors = Arc::new(SystemAuditors::new(&environment, &SearchRules::for_this_process(&environment), AUDITOR_TIME_LIMIT));
    ExitCode::from(run(&commands::fix::FixRun { environment: &environment, now, auditors }))
}

/// Run a `saw scan` command line with the system's environment, and add it to the run history.
fn run_scan(parsed: &Parsed, argv: &[SurrogateText]) -> ExitCode {
    ExitCode::from(recorded(parsed, argv, |heard| scan::scanned_into(parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal(), heard)))
}
