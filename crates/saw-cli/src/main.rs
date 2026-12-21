//! The `saw` command.

use std::ffi::OsString;
use std::io;
use std::sync::Arc;

use saw_cli::arguments::{self, Outcome, Parsed};
use saw_cli::commands;
use saw_cli::commands::audit::{self, AuditRun};
use saw_cli::commands::auth::{self, AuthRun};
use saw_cli::commands::doctor::{self, DoctorRun};
use saw_cli::commands::db::{self, DbRun};
use saw_cli::commands::guard::{self, GuardRun};
use saw_cli::commands::harden::{self, HardenRun};
use saw_cli::commands::hook::run_event::{self, HookRun};
use saw_cli::commands::hook::show_status::{self, HookReportRun};
use saw_cli::commands::hook::{install_report, repair_report, uninstall_report};
use saw_cli::commands::scan;
use saw_cli::in_process::{self, command_name, remind_of_the_watcher, say_refused};
use saw_cli::mcp::{self, McpRun};
use saw_domains::govern::classify_document::written;
use saw_engine::policy::advisory_update::OsvExports;
use saw_model::release::RELEASE;
use saw_platform::clock;
use saw_platform::env::{process_environment, Environment};
use saw_platform::network::{self, Request};
use saw_platform::programs::ExitCode;
use saw_platform::watch::schedule::service_manager_runner;
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
use saw_platform::search_paths::SearchRules;
use saw_platform::terminal::{self, StandardStream};
use saw_present::command_line::help;

const REFUSED: u8 = 2;
const DID_NOT_RUN: u8 = 4;

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("sec") {
        argv.remove(0);
    }
    match arguments::parse(&commands::root(), &argv) {
        Ok(Outcome::Version) => {
            println!("saw (stayawakebot) {RELEASE}");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Help(path)) => {
            let (command, prog) = commands::command_at(&commands::root(), &path);
            print!("{}", help::render(&command, &prog, terminal::columns(&Environment::from_process())));
            ExitCode::SUCCESS
        }
        Ok(Outcome::Run(parsed)) => {
            remind_of_the_watcher(&parsed);
            run_command(&parsed)
        }
        Err(refused) => {
            say_refused(&refused);
            ExitCode::from(REFUSED)
        }
    }
}

/// Run a parsed command line, or say this build does not run that command yet.
fn run_command(parsed: &Parsed) -> ExitCode {
    match command_name(parsed) {
        "" => Some(printed(parsed, commands::intro::welcome)),
        "intro" => Some(printed(parsed, |environment, terminal, out| commands::intro::run(parsed, environment, terminal, out))),
        "capabilities" => Some(printed(parsed, |environment, terminal, out| {
            commands::capabilities::run(parsed, &commands::root_this_build_runs(), environment, terminal, out)
        })),
        "completion" => Some(printed(parsed, |environment, terminal, out| {
            commands::completion::run(parsed, &commands::root_this_build_runs(), environment, terminal, out)
        })),
        "search" => Some(printed(parsed, |environment, terminal, out| commands::search::run(parsed, environment, terminal, out))),
        "serve" => Some(with_session_needs(|needs| {
            ExitCode::from(commands::serve::run(parsed, needs, &mut io::stdin().lock(), &mut io::stdout(), &mut io::stderr()))
        })),
        "audit" => Some(run_audit(parsed)),
        "auth" => run_auth(parsed),
        "doctor" => Some(run_doctor(parsed)),
        "db" => Some(run_db(parsed)),
        "guard" => Some(run_guard(parsed)),
        "mcp" => Some(run_mcp()),
        "scan" => Some(run_scan(parsed)),
        "fix" => Some(run_with_fix_needs("fix", |needs| commands::fix::run(parsed, needs))),
        "discard" => Some(run_with_fix_needs("discard", |needs| commands::discard::run(parsed, needs))),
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

/// Run a `saw audit` command line with the system's environment, clock, programs and network.
fn run_audit(parsed: &Parsed) -> ExitCode {
    ExitCode::from(audited_into(parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal()))
}

/// Run a `saw audit` command line, writing what it prints to the stream given: the exit status.
fn audited_into(parsed: &Parsed, out: &mut dyn io::Write, output_is_terminal: bool) -> u8 {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw audit: the command did not complete. OSError: {error}");
            return DID_NOT_RUN;
        }
    };
    let sign_in = || scan::github_sign_in(&environment, &transport, now);
    let seconds_now = || clock::now().map_or(0.0, |now| now.utc_microseconds as f64 / 1e6);
    let own_program = std::env::current_exe().map(|program| vec![program.display().to_string()]).unwrap_or_default();
    let needs = AuditRun {
        environment: &environment,
        now,
        output_is_terminal,
        error_is_terminal: StandardStream::Error.is_terminal(),
        transport: &transport,
        sign_in: &sign_in,
        runner: &service_manager_runner(),
        clock: &seconds_now,
        own_program,
    };
    audit::run(parsed, &needs, out, &mut io::stderr())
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
    let needs = DbRun { environment: &environment, now, exports: &exports };
    ExitCode::from(db::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr().lock()))
}

/// Run a `saw auth` command line with the system's environment, clock, network and GitHub sign-in.
fn run_auth(parsed: &Parsed) -> Option<ExitCode> {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw auth: the command did not complete. OSError: {error}");
            return Some(ExitCode::from(DID_NOT_RUN));
        }
    };
    let sign_in = || scan::github_sign_in(&environment, &transport, now);
    let needs = AuthRun { environment: &environment, now, output_is_terminal: StandardStream::Output.is_terminal(), transport: &transport, sign_in: &sign_in };
    auth::run(parsed, &needs, &mut io::stdout().lock(), &mut io::stderr()).map(ExitCode::from)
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
    let environment = std::env::vars_os().map(|(name, value)| (name.to_string_lossy().into_owned(), value.to_string_lossy().into_owned())).collect();
    match commands::govern::classify::run(parsed, &environment, &mut io::stdin().lock(), &mut io::stdout().lock()) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("saw govern classify: the command did not complete. OSError: {error}");
            ExitCode::from(DID_NOT_RUN)
        }
    }
}

/// The shape of a `saw hook` report command.
type HookReport = fn(&Parsed, &HookReportRun<'_>, &mut dyn io::Write, &mut dyn io::Write) -> io::Result<u8>;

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

fn run_scan(parsed: &Parsed) -> ExitCode {
    ExitCode::from(scan::scanned_into(parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal()))
}

/// Answer through a session that scans and audits with the system's environment, clock and programs.
fn with_session_needs(answer: impl FnOnce(&McpRun) -> ExitCode) -> ExitCode {
    let environment = Environment::from_process();
    let scan = |parsed: &Parsed, out: &mut dyn io::Write| scan::scanned_into(parsed, out, false);
    let audit = |parsed: &Parsed, out: &mut dyn io::Write| audited_into(parsed, out, false);
    let govern = |line: &[OsString]| in_process::govern_answer(line).document.map(|document| written(&document).into_bytes()).unwrap_or_default();
    answer(&McpRun { scan: &scan, audit: &audit, govern: &govern, environment: &environment, release: RELEASE })
}

/// Answer an editor's agent on standard input and output until it closes standard input.
fn run_mcp() -> ExitCode {
    with_session_needs(|needs| match mcp::serve(needs, &mut io::stdin().lock(), &mut io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("saw mcp could not start. The answer is not verified.");
            ExitCode::from(REFUSED)
        }
    })
}
