//! Reads what a program prints, as main's text-mode `subprocess.run` reads it.

use std::path::PathBuf;
use std::time::Duration;

use saw_utils::program_text::decoded_text;

use super::{run, Invocation};
use crate::env::Environment;

/// Run a program found on the search path with saw's environment, and read what it printed. Takes
/// its command line and its time limit. Returns the output as text, or None when the program is
/// absent, cannot start, exits with anything but 0 or runs past its limit.
pub fn printed_text(argv: &[String], timeout: Duration) -> Option<String> {
    let (program, args) = argv.split_first()?;
    let env = Environment::from_process().variables().clone();
    let invocation = Invocation { program: PathBuf::from(program), args: args.to_vec(), env, timeout, ..Invocation::default() };
    run(&invocation).ok().filter(|done| done.succeeded()).map(|done| decoded_text(&done.stdout))
}
