//! Persistence and backdoor sinks in user-owned configuration: the SSH authorized-keys file, shell
//! startup files, and git configuration that runs a command. All read-only.

pub mod git_config;
pub mod git_hooks;
pub mod shell_profile;
pub mod signals;
pub mod ssh_keys;

use std::path::{Path, PathBuf};

use saw_platform::files::{read_regular, Disk, Follow, LocalDisk};

/// Read a regular file as UTF-8 text, each bad byte sequence left out and each line ending made a
/// line feed, as main reads user-owned configuration. Takes the path. Returns the text, or None
/// when it cannot be read.
pub fn text_ignoring_bad_bytes(path: &Path) -> Option<String> {
    let bytes = read_regular(path, u64::MAX, Follow::Links, None).ok()?;
    let text: String = bytes.utf8_chunks().map(|chunk| chunk.valid()).collect();
    Some(if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text })
}

/// Tell whether other users may write to what a path names, following links. Takes the path.
/// Returns the answer, false when it cannot be looked at.
pub fn others_may_write(path: &Path) -> bool {
    LocalDisk::new(PathBuf::new()).others_may_write(&path.to_string_lossy())
}
