//! The options several commands carry, declared once, and the live output they ask for.

use std::io::Write;

use saw_platform::env::Environment;
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, show_spinner_while, LiveOutputAsked, Typewriter};

use crate::arguments::value_types::{jobs, seconds};
use crate::arguments::{Opt, Parsed};

/// Return `--stream`.
pub fn stream() -> Opt {
    Opt::flag(&["--stream"], "force_stream", "show live progress even when the output is not a terminal").absent_unless_given()
}

/// Return `--no-stream`.
pub fn no_stream() -> Opt {
    Opt::flag(&["--no-stream"], "no_stream", "plain instant lines; wins over --stream").absent_unless_given()
}

/// Return `-c/--config`.
pub fn config() -> Opt {
    Opt::value(&["-c", "--config"], "config", None, "your config file (default: the one saw's hooks were installed with)").naming_a_path()
}

/// Return `--progress`.
pub fn progress() -> Opt {
    Opt::value(&["--progress"], "progress", None, "write progress as one JSON object per line on stderr (start, step, target, done); the human progress stays off stderr")
        .choosing(&["jsonl"])
}

/// Return `--ask`.
pub fn ask() -> Opt {
    Opt::value(&["--ask"], "ask", None, "let a program answer the questions a terminal asks, one JSON object per line (questions on stderr, answers on stdin)")
        .choosing(&["jsonl"])
}

/// Return `--deadline`. Takes its help.
pub fn deadline(help: &'static str) -> Opt {
    Opt::value(&["--deadline"], "deadline", Some("SECONDS"), help).converting(seconds)
}

/// Return `-j/--jobs`. Takes its help.
pub fn jobs_option(help: &'static str) -> Opt {
    Opt::value(&["-j", "--jobs"], "jobs", Some("N"), help).converting(jobs)
}

/// Decide whether a command line's report is typed out on a stream, from `--stream`, `--no-stream`,
/// saw's environment and whether the stream is a terminal.
pub fn live_output_for(parsed: &Parsed, environment: &Environment, on_a_terminal: bool) -> bool {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    live_output_on(asked, environment_asked(environment), on_a_terminal)
}

/// Turn a spinner beside a label on the error stream while a command's silent step works, where its live output is on.
pub fn show_step_while<T>(label: &str, parsed: &Parsed, environment: &Environment, error_is_terminal: bool, err: &mut (dyn Write + Send), work: impl FnOnce() -> T) -> T {
    show_spinner_while(label, err, live_output_for(parsed, environment, error_is_terminal), work)
}

/// Give a stream that types a command's report out where its live output is on.
pub fn typed_out<'o, W: Write + ?Sized>(parsed: &Parsed, environment: &Environment, on_a_terminal: bool, stream: &'o mut W) -> Typewriter<'o, W> {
    Typewriter::new(stream, live_output_for(parsed, environment, on_a_terminal))
}
