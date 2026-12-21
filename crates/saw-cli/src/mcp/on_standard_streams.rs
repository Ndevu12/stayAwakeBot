//! Serves `saw mcp` on this process's standard streams, with this system's scan, audit and govern.

use std::ffi::OsString;
use std::io::{self, Write};

use saw_domains::govern::classify_document::written;
use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;

use super::{McpRun, serve};
use crate::arguments::Parsed;
use crate::commands::{audit, scan};
use crate::in_process::{self, REFUSED};

/// Answer an editor's agent on standard input and output until it closes standard input.
pub fn answer_on_standard_streams() -> ExitCode {
    let environment = Environment::from_process();
    let scan = |parsed: &Parsed, out: &mut dyn Write| scan::scanned_into(parsed, out, false);
    let audit = |parsed: &Parsed, out: &mut dyn Write| audit::audited_into(parsed, out, false);
    let govern = |line: &[OsString]| in_process::govern_answer(line).document.map(|document| written(&document).into_bytes()).unwrap_or_default();
    let needs = McpRun { scan: &scan, audit: &audit, govern: &govern, environment: &environment, release: RELEASE };
    match serve(&needs, &mut io::stdin().lock(), &mut io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("saw mcp could not start. The answer is not verified.");
            ExitCode::from(REFUSED)
        }
    }
}
