//! The options several commands carry, declared once.

use crate::arguments::value_types::{jobs, seconds};
use crate::arguments::Opt;

/// Return `--stream`.
pub fn stream() -> Opt {
    Opt::flag(&["--stream"], "force_stream", "show live progress even when the output is not a terminal").absent_unless_given()
}

/// Return `--no-stream`.
pub fn no_stream() -> Opt {
    Opt::flag(&["--no-stream"], "no_stream", "plain instant lines; wins over --stream").absent_unless_given()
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
