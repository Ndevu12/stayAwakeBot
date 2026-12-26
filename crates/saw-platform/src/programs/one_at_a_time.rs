//! Starts programs and makes pipes one at a time on macOS, where a pipe is marked to close in the
//! programs saw starts only after it is made. Elsewhere it is made marked, and nothing waits.

use std::sync::{Mutex, MutexGuard, PoisonError};

static STARTING: Mutex<()> = Mutex::new(());

/// Hold this while a program starts or a pipe is made: on macOS no other start or pipe goes on
/// meanwhile.
pub fn starting() -> Option<MutexGuard<'static, ()>> {
    cfg!(target_os = "macos").then(|| STARTING.lock().unwrap_or_else(PoisonError::into_inner))
}
