//! One run at a time in a folder, with a hold the system releases when the run ends.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// The file a run holds in its folder, kept there and never cleared.
pub const LOCK_NAME: &str = ".saw-lock";
const RETRY: Duration = Duration::from_millis(100);

/// Why a folder could not be held.
#[derive(Debug)]
pub enum HoldError {
    /// Another run still held the folder when the wait ran out.
    Busy,
    /// The lock file could not be opened or locked.
    Unheld(io::Error),
}

/// A run's hold on a folder, let go when dropped.
#[derive(Debug)]
pub struct FolderHold {
    _file: File,
}

/// Hold an existing folder for this run, waiting up to `wait` for another run to let go.
pub fn hold(folder: &Path, wait: Duration) -> Result<FolderHold, HoldError> {
    let file = open_lock_file(&folder.join(LOCK_NAME)).map_err(HoldError::Unheld)?;
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(FolderHold { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(HoldError::Unheld(error)),
        }
        if Instant::now() >= deadline {
            return Err(HoldError::Busy);
        }
        sleep(RETRY);
    }
}

#[cfg(unix)]
fn open_lock_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)
}

#[cfg(not(unix))]
fn open_lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}
