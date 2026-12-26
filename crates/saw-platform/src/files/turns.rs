//! Lets one run of saw at a time change files that belong together, and other runs read them in between.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{Follow, open_regular};

/// How long to wait for another run, which a person may have paused.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
const BETWEEN_TRIES: Duration = Duration::from_millis(20);

/// A turn at the files, which ends when it is dropped or its process ends.
#[derive(Debug)]
pub struct Turn(#[allow(dead_code)] File);

/// Wait until no other run changes or reads the files a turn file stands for, and make that file when it is missing.
/// None where no turn could be had: the system keeps none there, or another run held it for a minute.
pub fn turn_to_change(turn_file: &Path) -> Option<Turn> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    held(options.open(turn_file).ok()?, File::try_lock)
}

/// Wait until no other run changes the files a turn file stands for. None where no turn could be had, or no run has changed them yet.
pub fn turn_to_read(turn_file: &Path) -> Option<Turn> {
    held(open_regular(turn_file, Follow::Links, None).ok()?.0, File::try_lock_shared)
}

fn held(file: File, take: fn(&File) -> Result<(), TryLockError>) -> Option<Turn> {
    let began = Instant::now();
    loop {
        match take(&file) {
            Ok(()) => return Some(Turn(file)),
            Err(TryLockError::WouldBlock) if began.elapsed() < LONGEST_WAIT => std::thread::sleep(BETWEEN_TRIES),
            Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}
