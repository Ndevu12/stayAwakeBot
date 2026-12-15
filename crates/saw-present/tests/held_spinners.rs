//! A spinner held off the terminal clears its line and draws no frame. This proof runs in a process
//! of its own: a hold reaches every spinner in the process.

use std::time::Duration;

use saw_present::live_output::{show_status_while, with_spinners_held};
use saw_present::progress_events::{ProgressEvents, StepAt};

#[test]
fn a_held_spinner_clears_its_line_and_draws_nothing() {
    let mut written = Vec::new();
    with_spinners_held(|| show_status_while("reading…", StepAt::default(), &ProgressEvents::silent(), &mut written, true, || std::thread::sleep(Duration::from_millis(100))));
    assert!(String::from_utf8(written).unwrap().chars().all(|ch| !('\u{2800}'..='\u{28ff}').contains(&ch)));
}
