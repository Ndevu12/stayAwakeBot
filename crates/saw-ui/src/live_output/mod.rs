//! The live output a person at a terminal sees while a run works: the decision whether to show it,
//! the typewriter that writes a finished report, the spinner over a silent step and the sweep board.

mod held_spinners;
mod shared_stream;
mod spinner;
mod sweep_board;
mod typewriter;

pub use held_spinners::with_spinners_held;
pub use shared_stream::{SharedStream, SharedWriter};
pub use spinner::{SpinnerLabel, show_labelled_spinner_while, show_spinner_while};
pub use sweep_board::{Region, SweepBoard, finished_line, fitted, painted_finished_line, region_lines};
pub use typewriter::Typewriter;

/// What a person asked of live output: on, off, both or neither.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveOutputAsked {
    pub on: bool,
    pub off: bool,
}

/// Decide whether a stream shows live output, from what the command line and saw's environment
/// asked and whether the stream is a terminal. Asked off wins over asked on.
pub fn live_output_on(command_line: LiveOutputAsked, environment: LiveOutputAsked, on_a_terminal: bool) -> bool {
    if command_line.off || environment.off {
        return false;
    }
    command_line.on || environment.on || on_a_terminal
}
