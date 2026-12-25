//! Runs a `saw audit` line with this system's environment, clock, programs and network.

use std::env;
use std::io;

use saw_platform::clock;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::{self, Request};
use saw_platform::terminal::StandardStream;
use saw_platform::watch::schedule::service_manager_runner;

use super::{AuditRun, run};
use crate::arguments::Parsed;
use crate::commands::scan;

const DID_NOT_RUN: u8 = 4;

/// Run a `saw audit` command line, writing what it prints to the stream given: the exit status.
pub fn audited_into(parsed: &Parsed, out: &mut dyn io::Write, output_is_terminal: bool, verdict_heard: &dyn Fn(&str, usize)) -> u8 {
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
    let needs = AuditRun {
        environment: &environment,
        now,
        output_is_terminal,
        error_is_terminal: StandardStream::Error.is_terminal(),
        transport: &transport,
        sign_in: &sign_in,
        runner: &service_manager_runner(),
        clock: &seconds_now,
        own_program: saw_beside_this_program(),
        verdict_heard,
    };
    run(parsed, &needs, out, &mut io::stderr())
}

/// Name the `saw` in the running program's folder, else the running program. Empty for neither.
fn saw_beside_this_program() -> Vec<String> {
    let Ok(running) = env::current_exe() else { return Vec::new() };
    let saw = running.with_file_name(format!("saw{}", env::consts::EXE_SUFFIX));
    let program = if saw.is_file() { saw } else { running };
    vec![program.display().to_string()]
}
