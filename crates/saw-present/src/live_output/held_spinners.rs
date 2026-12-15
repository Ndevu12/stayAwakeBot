//! Keeps every spinner off the terminal while something else talks to the person at it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::Duration;

static HOLDS: AtomicUsize = AtomicUsize::new(0);
const SETTLE: Duration = Duration::from_millis(200);

struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        HOLDS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Tell whether a spinner must stay off the terminal. Returns true while something holds it.
pub(super) fn spinners_held() -> bool {
    HOLDS.load(Ordering::SeqCst) > 0
}

/// Keep every running spinner off the terminal, its line cleared, while work talks to the person at
/// it. Takes the work, run once the spinners have had time to step aside. Returns what it returns.
pub fn with_spinners_held<T>(work: impl FnOnce() -> T) -> T {
    HOLDS.fetch_add(1, Ordering::SeqCst);
    let _release = Release;
    sleep(SETTLE);
    work()
}
