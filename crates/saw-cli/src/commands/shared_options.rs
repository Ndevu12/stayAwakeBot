//! The options several commands carry, declared once.

use crate::arguments::value_types::{jobs, seconds};
use crate::arguments::Opt;

/// Return `--stream` and `--no-stream`.
pub fn streaming() -> [Opt; 2] {
    [
        Opt::flag(None, "--stream", "force_stream", "show live progress even when the output is not a terminal").absent_unless_given(),
        Opt::flag(None, "--no-stream", "no_stream", "plain instant lines; wins over --stream").absent_unless_given(),
    ]
}

/// Return `--progress`.
pub fn progress() -> Opt {
    Opt::value(None, "--progress", "progress", None, "write progress as one JSON object per line on stderr (start, step, target, done); the human progress stays off stderr")
        .choosing(&["jsonl"])
}

/// Return `--deadline`. Takes its help.
pub fn deadline(help: &'static str) -> Opt {
    Opt::value(None, "--deadline", "deadline", Some("SECONDS"), help).converting(seconds)
}

/// Return `-j/--jobs`. Takes its help.
pub fn jobs_option(help: &'static str) -> Opt {
    Opt::value(Some("-j"), "--jobs", "jobs", Some("N"), help).converting(jobs)
}
