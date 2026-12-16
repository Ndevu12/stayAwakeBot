//! The live output a person at a terminal sees while a run works: the decision whether to show it,
//! the typewriter that writes a finished report, and the spinner over a silent step, as main's
//! `utils.streaming` writes them.

mod held_spinners;
mod shared_stream;
mod spinner;
mod sweep_board;
mod typewriter;

pub use held_spinners::with_spinners_held;
pub use shared_stream::{SharedStream, SharedWriter};
pub use spinner::show_status_while;
pub use sweep_board::{Region, SweepBoard, finished_line, fitted, painted_finished_line, region_lines};
pub use typewriter::Typewriter;

use saw_platform::env::Environment;
use saw_platform::terminal::StandardStream;

/// What the command line asked of live output: `--stream` asks it on, `--no-stream` asks it off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveOutputAsked {
    pub on: bool,
    pub off: bool,
}

/// Decide whether this run shows live output on a stream. Takes saw's environment, what the command
/// line asked, and whether the stream is a terminal. Returns the answer.
pub fn live_output_on(environment: &Environment, asked: LiveOutputAsked, on_a_terminal: bool) -> bool {
    if asked.off || environment.stream_disabled() {
        return false;
    }
    asked.on || environment.stream_forced() || on_a_terminal
}

/// Decide whether this run shows live output on one of saw's standard streams. Takes saw's
/// environment, what the command line asked, and the stream. Returns the answer.
pub fn live_output_on_stream(environment: &Environment, asked: LiveOutputAsked, stream: StandardStream) -> bool {
    live_output_on(environment, asked, stream.is_terminal())
}
