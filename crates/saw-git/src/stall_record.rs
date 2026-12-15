//! Keeps, for a stretch of work, the git commands a pass did not run or that did not answer, as
//! main's `stalls_recorded` does.

use std::cell::RefCell;

thread_local! {
    static RECORDING: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

/// Put back the recording that was open before one began, even when the work panics.
struct Reopened(Option<Vec<String>>);

impl Drop for Reopened {
    fn drop(&mut self) {
        let outer = self.0.take();
        RECORDING.with(|recording| *recording.borrow_mut() = outer);
    }
}

/// Do some work, keeping each git command a pass did not run or that did not answer while it ran on
/// this thread. Takes the work. Returns what the work returned, and the lines kept, in order. A
/// recording begun inside another keeps its lines to itself, as main's does.
pub fn stalls_recorded<R>(work: impl FnOnce() -> R) -> (R, Vec<String>) {
    let reopened = Reopened(RECORDING.with(|recording| recording.borrow_mut().replace(Vec::new())));
    let answer = work();
    let kept = RECORDING.with(|recording| recording.borrow_mut().take()).unwrap_or_default();
    drop(reopened);
    (answer, kept)
}

/// Keep a line in the recording open on this thread, when one is. Takes the line.
pub(crate) fn keep(line: &str) {
    RECORDING.with(|recording| {
        if let Some(lines) = recording.borrow_mut().as_mut() {
            lines.push(line.to_string());
        }
    });
}
