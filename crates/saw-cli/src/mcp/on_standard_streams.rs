//! Serves `saw mcp` on this process's standard streams, and gives `saw serve` the same session.

use std::ffi::OsString;
use std::io::{self, Write};

use saw_domains::govern::classify_document::written;
use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;
use saw_platform::programs::standard_input::answered_until_closed;

use super::{McpRun, serve};
use crate::arguments::Parsed;
use crate::commands::{audit, scan};
use crate::in_process::{self, REFUSED};

/// Answer through a session that scans, audits and governs with this system's environment and programs.
pub fn with_session_needs(answer: impl FnOnce(&McpRun) -> ExitCode) -> ExitCode {
    let environment = Environment::from_process();
    let scan = |parsed: &Parsed, out: &mut dyn Write| scan::scanned_into(parsed, out, false, &|_, _| {});
    let audit = |parsed: &Parsed, out: &mut dyn Write| audit::audited_into(parsed, out, false, &|_, _| {});
    let govern = |line: &[OsString]| in_process::govern_answer(line).document.map(|document| written(&document).into_bytes()).unwrap_or_default();
    answer(&McpRun { scan: &scan, audit: &audit, govern: &govern, environment: &environment, release: RELEASE })
}

/// Answer an editor's agent on standard input and output until it closes standard input.
pub fn answer_on_standard_streams() -> ExitCode {
    answered_until_closed(|input| {
        with_session_needs(|needs| match serve(needs, input, &mut io::stdout()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("saw mcp could not start. The answer is not verified.");
                ExitCode::from(REFUSED)
            }
        })
    })
}
