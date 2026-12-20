//! Replays an operator's git command in a copy saw owns of the repository it acts on, and reads
//! what it would change there before anything reaches the operator's folder.

pub mod apply;
pub mod asked;
mod checkouts;
pub mod command;
mod fetches;
pub mod gh;
pub mod holding;
pub mod in_progress;
pub mod judged;
pub mod listings;
pub mod locate;
pub mod pull;
pub mod refusal;
pub mod replay;
pub mod reproduce;
pub mod result;
pub mod runs_from_the_folder;
pub mod signing;
pub mod written;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;

use crate::attributes::regular_file;
use crate::{Call, Git, Request};

pub use command::ReplayedCommand;
pub use locate::{Location, locate};
pub use gh::replay_gh;
pub use replay::{replay, replay_with};
pub use reproduce::{Holding, reproduce};
pub use result::{FileChange, IndexChange, RefChange, Replayed};

/// The most bytes read of one operation state file or ref log.
pub const LARGEST_STATE_FILE: u64 = 16 << 20;
/// The operation state files a replay copies and reads back.
pub const STATE_FILES: [&str; 7] = ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "SQUASH_MSG", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD"];
/// The refs git points at commits a command leaves behind.
pub const PSEUDO_REFS: [&str; 2] = ["ORIG_HEAD", "AUTO_MERGE"];
/// The operation state folders a replay notes.
pub const STATE_FOLDERS: [&str; 3] = ["rebase-merge", "rebase-apply", "sequencer"];
const SMALL_TEXT_BYTES: u64 = 4096;

/// Run a request, None when git gave no answer.
fn ran(git: &Git, request: &Request) -> Option<Finished> {
    git.run(request).ok()
}

/// Give the output of a request that succeeded, None for one that did not.
pub fn output_of(git: &Git, request: &Request) -> Option<Vec<u8>> {
    ran(git, request).filter(Finished::succeeded).map(|done| done.stdout)
}

/// Read what a program printed, each line ending written as `\n`.
fn printed_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n").replace('\r', "\n")
}

/// Tell whether a request succeeded.
pub(crate) fn succeeded(git: &Git, request: &Request) -> bool {
    output_of(git, request).is_some()
}

/// Give the trimmed text of a request that succeeded, empty for one that did not.
pub fn text_of(git: &Git, request: &Request) -> String {
    String::from_utf8_lossy(&output_of(git, request).unwrap_or_default()).trim().to_string()
}

/// Build a request in a repository fed some bytes.
pub(crate) fn fed<'a>(repo: &'a Path, call: Call, input: Vec<u8>) -> Request<'a> {
    let mut request = Request::new(Some(repo), call);
    request.stdin = Some(input);
    request
}

/// Give the inherited environment with an index file named.
pub(crate) fn naming_the_index(git: &Git, index: &Path) -> BTreeMap<OsString, OsString> {
    let mut env = git.inherited.clone();
    env.insert("GIT_INDEX_FILE".into(), index.as_os_str().to_os_string());
    env
}

/// Read a regular file within the state budget without following a link at its name.
fn state_bytes(path: &Path) -> Option<Vec<u8>> {
    regular_file(path, LARGEST_STATE_FILE)
}

/// Read a small text file without following a link, empty when it cannot be read.
pub(crate) fn small_text(path: &Path) -> String {
    regular_file(path, SMALL_TEXT_BYTES).map(|data| String::from_utf8_lossy(&data).into_owned()).unwrap_or_default()
}

/// Read a small file as UTF-8 text, empty for a file not read, None for one not UTF-8.
pub(crate) fn small_utf8_text(path: &Path) -> Option<String> {
    regular_file(path, SMALL_TEXT_BYTES).map_or(Some(String::new()), |data| String::from_utf8(data).ok())
}

/// Tell whether anything is at a path, a link included.
pub(crate) fn exists_at(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}
