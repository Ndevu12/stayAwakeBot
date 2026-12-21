//! The `saw` command.

use std::io;
use std::sync::Arc;

use saw_cli::arguments::{self, Outcome, Parsed};
use saw_cli::commands;
use saw_cli::commands::audit::{self, AuditRun};
use saw_cli::commands::db::{self, DbRun};
use saw_cli::commands::guard::{self, GuardRun};
use saw_cli::commands::harden::{self, HardenRun};
use saw_cli::commands::hook::run_event::{self, HookRun};
use saw_cli::commands::hook::show_status::{self, HookReportRun};
use saw_cli::commands::hook::{install_report, repair_report, uninstall_report};
use saw_cli::commands::scan::{self, ScanRun};
use saw_cli::commands::watch::reminder::watcher_reminder;
use saw_cli::mcp::{self, McpRun};
use saw_cli::standin::found_programs::real_saw;
use saw_engine::policy::advisory_update::OsvExports;
use saw_model::release::RELEASE;
use saw_platform::clock;
use saw_platform::env::{process_environment, Environment};
use saw_platform::network::{self, Request};
use saw_platform::programs::ExitCode;
use saw_platform::watch::schedule::service_manager_runner;
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
use saw_platform::programs::pager::SystemPager;
use saw_platform::search_paths::SearchRules;
use saw_platform::terminal::{self, StandardStream};
use saw_present::command_line::help;

const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;
const DID_NOT_RUN: u8 = 4;
/// The `saw govern` actions the stand-in carries out by its own name.
const PLACEMENT_ACTIONS: [&str; 3] = ["install", "status", "uninstall"];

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
            let path: Vec<String> = refused.prog.split(' ').skip(1).map(String::from).collect();
            let (command, prog) = commands::command_at(&commands::root(), &path);
            eprint!("{}", help::usage_text(&command, &prog, terminal::columns(&Environment::from_process())));
            eprintln!("{}: error: {}", refused.prog, refused.message);
            ExitCode::from(REFUSED)
        }
    }
}

/// Print the watcher's reminder on stderr before any command but `saw watch`.
fn remind_of_the_watcher(parsed: &Parsed) {
    if !matches!(command_name(parsed), "" | "watch")
        && let Some(line) = watcher_reminder(&Environment::from_process())
    {
        eprintln!("{line}");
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
        "db" => Some(run_db(parsed)),
        "guard" => Some(run_guard(parsed)),
        "mcp" => Some(run_mcp()),
        "scan" => Some(run_scan(parsed)),
        "harden" => run_harden(parsed),
        "govern" if parsed.text("govern_action") == Some("classify") => Some(run_govern_classify(parsed)),
        "govern" if parsed.text("govern_action") == Some("let-in") => Some(commands::govern::let_in::run(parsed)),
        "govern" if parsed.text("govern_action") == Some("prepare") => Some(commands::govern::prepare::run(parsed)),
        "govern" if parsed.text("govern_action") == Some("apply") => Some(commands::govern::apply::run(parsed)),
        "govern" if parsed.text("govern_action") == Some("verdict") => Some(commands::govern::verdict::run(parsed)),
        "govern" if parsed.text("govern_action") == Some("restore") => Some(commands::govern::restore::run(parsed)),
        "govern" if parsed.text("govern_action") == Some("trust") => Some(commands::govern::trust::run(parsed)),
        "govern" => parsed.text("govern_action").filter(|action| PLACEMENT_ACTIONS.contains(action)).map(commands::govern::placement::run),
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
    .unwrap_or_else(|| {
        eprintln!("saw: this command is not yet available in this build");
        ExitCode::from(NOT_PORTED)
    })
}

/// Name the command a parsed line runs, reading an alias for the command it stands for. Takes the
/// line. Returns the name, empty for none.
fn command_name(parsed: &Parsed) -> &'static str {
    let (command, _) = commands::command_at(&commands::root(), &parsed.command[..parsed.command.len().min(1)]);
    if parsed.command.is_empty() { "" } else { command.name }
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

/// Run a `saw scan` command line with the system's environment and clock.
fn run_scan(parsed: &Parsed) -> ExitCode {
    ExitCode::from(scanned_into(parsed, &mut io::stdout().lock(), StandardStream::Output.is_terminal()))
}

/// Run a `saw scan` command line, writing what it prints to the stream given: the exit status.
fn scanned_into(parsed: &Parsed, out: &mut dyn io::Write, output_is_terminal: bool) -> u8 {
    let environment = Environment::from_process();
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let pager = SystemPager::new(&environment, SearchRules::for_this_process(&environment));
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("saw scan: the command did not complete. OSError: {error}");
            return DID_NOT_RUN;
        }
    };
    let sign_in = || scan::github_sign_in(&environment, &transport, now);
    let needs = ScanRun {
        environment: &environment,
        now,
        clock: clock::now,
        output_is_terminal,
        error_is_terminal: StandardStream::Error.is_terminal(),
        release: RELEASE,
        pager: &pager,
        transport: &transport,
        auditors: Arc::new(SystemAuditors::new(&environment, &SearchRules::for_this_process(&environment), AUDITOR_TIME_LIMIT)),
        sign_in: &sign_in,
    };
    scan::run(parsed, &needs, out, &mut io::stderr())
}

/// Answer through a session that scans and audits with the system's environment, clock and programs.
fn with_session_needs(answer: impl FnOnce(&McpRun) -> ExitCode) -> ExitCode {
    let environment = Environment::from_process();
    let scan = |parsed: &Parsed, out: &mut dyn io::Write| scanned_into(parsed, out, false);
    let audit = |parsed: &Parsed, out: &mut dyn io::Write| audited_into(parsed, out, false);
    answer(&McpRun { scan: &scan, audit: &audit, find_saw: &real_saw, environment: &environment, release: RELEASE })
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
