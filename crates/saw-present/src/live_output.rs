//! Covers a silent step with a progress event or saw-ui's spinner, and reads what saw's environment
//! asks of live output.

use std::io::Write;

use saw_platform::env::Environment;
use saw_ui::live_output::{LiveOutputAsked, show_spinner_while};

use crate::progress_events::{ProgressEvents, StepAt};

/// Read what saw's environment asks of live output.
pub fn environment_asked(environment: &Environment) -> LiveOutputAsked {
    LiveOutputAsked { on: environment.stream_forced(), off: environment.stream_disabled() }
}

/// Tell whether a person reads a stream: live output was asked on, or the stream is a terminal.
pub fn a_person_reads(asked_on: bool, environment: &Environment, on_a_terminal: bool) -> bool {
    asked_on || environment.stream_forced() || on_a_terminal
}

/// Cover a silent step while its work runs: write a progress event for the step when events are on,
/// else turn a spinner beside the label on `out` while live output is on. Gives what the work gives.
pub fn show_status_while<W: Write + Send + ?Sized, T>(
    label: &str,
    at: StepAt,
    events: &ProgressEvents<'_>,
    out: &mut W,
    live: bool,
    work: impl FnOnce() -> T,
) -> T {
    if events.enabled() {
        let _ = events.step(label, label, at);
        return work();
    }
    show_spinner_while(label, out, live, work)
}
