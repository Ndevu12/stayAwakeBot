//! Runs a `saw scan` line with this system's environment, clock, network, pager and auditors.

use std::io;
use std::sync::Arc;

use saw_model::release::RELEASE;
use saw_platform::clock;
use saw_platform::env::{Environment, process_environment};
use saw_platform::network::{self, Request};
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
use saw_platform::programs::pager::SystemPager;
use saw_platform::search_paths::SearchRules;
use saw_platform::terminal::StandardStream;

use super::{ScanRun, github_sign_in, run};
use crate::arguments::Parsed;

const DID_NOT_RUN: u8 = 4;

/// Run a `saw scan` command line, writing what it prints to the stream given: the exit status.
pub fn scanned_into(parsed: &Parsed, out: &mut dyn io::Write, output_is_terminal: bool, verdict_heard: &dyn Fn(&str, usize)) -> u8 {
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
    let sign_in = || github_sign_in(&environment, &transport, now);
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
        verdict_heard,
    };
    run(parsed, &needs, out, &mut io::stderr())
}
